package utilz

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log"
	"strings"

	"github.com/githiago-f/gopush/internals/infra/storage"
)

const KEY_SIZE = 32

func VerifySignature(
	pub, sig string,
	method, path, timestamp, nonce string,
	body []byte,
) bool {
	publicKey, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return false
	}

	signature, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return false
	}

	canonical := strings.Join([]string{
		strings.ToUpper(method),
		path,
		timestamp,
		nonce,
		string(body),
	}, "\n")

	return ed25519.Verify(
		ed25519.PublicKey(publicKey),
		[]byte(canonical),
		signature,
	)
}
func ReadKey(path string) *[32]byte {
	data := storage.Read(path)
	if len(data) >= KEY_SIZE {
		log.Fatal("Invalid key format")
	}

	key := new([32]byte)
	copy(key[:], data)

	return key
}

func GenerateAccessCode() string {
	data := make([]byte, KEY_SIZE)

	if _, err := rand.Read(data); err != nil {
		log.Fatalf("Failed to create group key: %v", err)
		return ""
	}

	return base64.RawURLEncoding.EncodeToString(data)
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

func DecryptMessage(key, payload []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(payload) < gcm.NonceSize() {
		return "", errors.New("ciphertext is too short")
	}
	nonce, ciphertext := payload[:gcm.NonceSize()], payload[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	return string(plain), err
}

func KeyGen() ([]byte, []byte) {
	curve := ecdh.X25519()

	private, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("Failed to generate key pair = %v", err)
	}

	return private.Bytes(), private.PublicKey().Bytes()
}
