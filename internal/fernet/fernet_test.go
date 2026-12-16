package fernet

import (
	"crypto/sha256"
	"testing"
)

func TestDecryptPythonVector(t *testing.T) {
	t.Parallel()
	key, err := ParseKey("JiTIjz8JOruhmNKj31NeswDlgPgRj0Ox_R3HDpTNcTc=")
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := key.Decrypt("gAAAAABrBWZHHyXVpWNutVPzwSkUlQQ1xefANza-aBff8-i9lhNJArA9j3PpWoo8yjVfG83RabWJdjCewkVI9WhV8PFUIPHm7R0Emzzs1V2dsHEr4g0smr8=")
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(plaintext) != [32]byte{
		0x12, 0x21, 0x58, 0xde, 0x68, 0x26, 0x67, 0xc3,
		0xa2, 0x7b, 0xc4, 0xb6, 0x69, 0x8c, 0x2a, 0x00,
		0xd1, 0x13, 0xe7, 0x6c, 0x0d, 0xf9, 0xf7, 0x0b,
		0x17, 0xb2, 0x3d, 0x55, 0xf9, 0x6e, 0x26, 0x80,
	} {
		t.Fatalf("unexpected plaintext: %q", plaintext)
	}
}

func TestRoundTripAndTamperDetection(t *testing.T) {
	t.Parallel()
	encoded, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	token, err := key.Encrypt([]byte("evidence"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := key.Decrypt(token)
	if err != nil || string(plaintext) != "evidence" {
		t.Fatalf("round trip failed: %q, %v", plaintext, err)
	}
	tampered := []byte(token)
	tampered[len(tampered)-2] ^= 1
	if _, err := key.Decrypt(string(tampered)); err == nil {
		t.Fatal("tampered token was accepted")
	}
}
