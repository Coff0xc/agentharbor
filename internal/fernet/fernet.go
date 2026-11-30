package fernet

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const version = 0x80

type Key struct {
	signing []byte
	crypto  []byte
}

func ParseKey(encoded string) (*Key, error) {
	raw, err := base64.URLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid Fernet key")
	}
	return &Key{signing: raw[:16], crypto: raw[16:]}, nil
}

func GenerateKey() (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(raw), nil
}

func (key *Key) Encrypt(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key.crypto)
	if err != nil {
		return "", err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	padding := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := make([]byte, len(plaintext)+padding)
	copy(padded, plaintext)
	for index := len(plaintext); index < len(padded); index++ {
		padded[index] = byte(padding)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	token := bytes.NewBuffer(nil)
	token.WriteByte(version)
	timestamp := make([]byte, 8)
	binary.BigEndian.PutUint64(timestamp, uint64(time.Now().Unix()))
	token.Write(timestamp)
	token.Write(iv)
	token.Write(ciphertext)
	mac := hmac.New(sha256.New, key.signing)
	mac.Write(token.Bytes())
	token.Write(mac.Sum(nil))
	return base64.URLEncoding.EncodeToString(token.Bytes()), nil
}

func (key *Key) Decrypt(encoded string) ([]byte, error) {
	raw, err := base64.URLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("invalid Fernet token")
	}
	if len(raw) < 1+8+aes.BlockSize+aes.BlockSize+sha256.Size || raw[0] != version {
		return nil, errors.New("invalid Fernet token")
	}
	message, supplied := raw[:len(raw)-sha256.Size], raw[len(raw)-sha256.Size:]
	mac := hmac.New(sha256.New, key.signing)
	mac.Write(message)
	if !hmac.Equal(supplied, mac.Sum(nil)) {
		return nil, errors.New("invalid Fernet authentication")
	}
	iv := message[9 : 9+aes.BlockSize]
	ciphertext := message[9+aes.BlockSize:]
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("invalid Fernet ciphertext")
	}
	block, err := aes.NewCipher(key.crypto)
	if err != nil {
		return nil, err
	}
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)
	padding := int(plaintext[len(plaintext)-1])
	if padding < 1 || padding > aes.BlockSize || padding > len(plaintext) {
		return nil, errors.New("invalid Fernet padding")
	}
	if !bytes.Equal(plaintext[len(plaintext)-padding:], bytes.Repeat([]byte{byte(padding)}, padding)) {
		return nil, errors.New("invalid Fernet padding")
	}
	return plaintext[:len(plaintext)-padding], nil
}

func WrapKey(auditKey string) (string, error) {
	digest := hmac.New(sha256.New, []byte(auditKey))
	digest.Write([]byte("node-evidence-wrapping-v1"))
	return base64.URLEncoding.EncodeToString(digest.Sum(nil)), nil
}
