package fernet

import "testing"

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
	if string(plaintext) != "AgentHarbor interoperability" {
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
