package utilz

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"log"

	"github.com/githiago-f/gopush/internals/infra/storage"
)

const KEY_SIZE = 32

func ReadKey(path string) *[32]byte {
	data := storage.Read(path)
	if len(data) >= KEY_SIZE {
		log.Fatal("Invalid key format")
	}

	key := new([32]byte)
	copy(key[:], data)

	return key
}

func GroupKey(path string) {
	key := make([]byte, KEY_SIZE)

	if _, err := rand.Read(key); err != nil {
		log.Fatalf("Failed to create group key: %v", err)
	}

	storage.Save(path, key)
}

func Derive(privateKey, peerPublicKey string) (cipher.AEAD, error) {
	curve := ecdh.X25519()

	privBytes, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil {
		return nil, err
	}

	pubBytes, err := base64.StdEncoding.DecodeString(peerPublicKey)
	if err != nil {
		return nil, err
	}

	priv, err := curve.NewPrivateKey(privBytes)
	if err != nil {
		return nil, err
	}

	pub, err := curve.NewPublicKey(pubBytes)
	if err != nil {
		return nil, err
	}

	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}

	key := sha256.Sum256(
		append([]byte("notification-e2ee-v1"), shared...),
	)

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}

func EncryptMessage(key []byte, message, output string) []byte {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		log.Fatal(err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		log.Fatal(err)
	}

	nonce := make([]byte, gcm.NonceSize())

	if _, err := rand.Read(nonce[:]); err != nil {
		log.Fatal(err)
	}

	ciphertext := gcm.Seal(nil, nonce, []byte(message), nil)
	payload := append(nonce, ciphertext...)

	return payload
}

func KeyGen() ([]byte, []byte) {
	curve := ecdh.X25519()

	private, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("Failed to generate key pair = %v", err)
	}

	return private.Bytes(), private.PublicKey().Bytes()
}
