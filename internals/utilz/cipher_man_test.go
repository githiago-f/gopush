package utilz

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptNotification(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, KEY_SIZE)
	payload := EncryptMessage(key, "topic notification", "")
	plain, err := DecryptMessage(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	if plain != "topic notification" {
		t.Fatalf("unexpected plaintext %q", plain)
	}
	payload[len(payload)-1] ^= 1
	if _, err := DecryptMessage(key, payload); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
}
