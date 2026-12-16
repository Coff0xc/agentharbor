package fernet

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func TestPropertyRoundTripTamperAndWrongKey(t *testing.T) {
	t.Parallel()
	for i := 0; i < 64; i++ {
		encoded, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		key, err := ParseKey(encoded)
		if err != nil {
			t.Fatal(err)
		}
		plain := make([]byte, i*17)
		if _, err := rand.Read(plain); err != nil {
			t.Fatal(err)
		}
		token, err := key.Encrypt(plain)
		if err != nil {
			t.Fatal(err)
		}
		got, err := key.Decrypt(token)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("round-trip failed i=%d err=%v", i, err)
		}
		raw, err := base64.URLEncoding.DecodeString(token)
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)/2] ^= 0x01
		if _, err := key.Decrypt(base64.URLEncoding.EncodeToString(raw)); err == nil {
			t.Fatal("bit flip in ciphertext or MAC was accepted")
		}
		other, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		wrong, err := ParseKey(other)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := wrong.Decrypt(token); err == nil {
			t.Fatal("foreign key decrypted a token")
		}
	}
}

func TestPropertyParseKeyRejectsWrongLength(t *testing.T) {
	t.Parallel()
	for _, raw := range [][]byte{nil, {}, bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{1}, 31), bytes.Repeat([]byte{1}, 33)} {
		if _, err := ParseKey(base64.URLEncoding.EncodeToString(raw)); err == nil {
			t.Fatalf("accepted key of %d bytes", len(raw))
		}
	}
}

func TestCounterexampleTokensDoNotExpire(t *testing.T) {
	t.Parallel()
	// Standard Fernet rejects old timestamps. This implementation authenticates
	// the timestamp and then ignores it, so historical evidence remains readable.
	key, err := ParseKey("JiTIjz8JOruhmNKj31NeswDlgPgRj0Ox_R3HDpTNcTc=")
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := key.Decrypt("gAAAAABrBWZHHyXVpWNutVPzwSkUlQQ1xefANza-aBff8-i9lhNJArA9j3PpWoo8yjVfG83RabWJdjCewkVI9WhV8PFUIPHm7R0Emzzs1V2dsHEr4g0smr8=")
	if err != nil || sha256.Sum256(plaintext) != [32]byte{
		0x12, 0x21, 0x58, 0xde, 0x68, 0x26, 0x67, 0xc3,
		0xa2, 0x7b, 0xc4, 0xb6, 0x69, 0x8c, 0x2a, 0x00,
		0xd1, 0x13, 0xe7, 0x6c, 0x0d, 0xf9, 0xf7, 0x0b,
		0x17, 0xb2, 0x3d, 0x55, 0xf9, 0x6e, 0x26, 0x80,
	} {
		t.Fatalf("historical token rejected: %q %v", plaintext, err)
	}
}
