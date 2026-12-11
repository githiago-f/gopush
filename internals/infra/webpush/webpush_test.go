package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/githiago-f/gopush/internals/app/model/topic"
)

func TestAllowedEndpoint(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://fcm.googleapis.com/fcm/send/abc":           true,
		"https://web.push.apple.com/QGx":                    true,
		"https://jmt17.google.com/fcm/send/x":               true,
		"https://api.push.apple.com/x":                      true,
		"https://updates.push.services.mozilla.com/wpush/x": true,
		"https://wns2-par02p.notify.windows.com/w/?token=x": true,
		"http://fcm.googleapis.com/fcm/send/abc":            false,
		"https://fcm.googleapis.com:8443/x":                 false,
		"https://user@fcm.googleapis.com/x":                 false,
		"https://192.168.0.124/api":                         false,
		"https://localhost/x":                               false,
		"https://evil.com/fcm.googleapis.com":               false,
		"https://fcm.googleapis.com.evil.com/x":             false,
		"https://push.apple.com/x":                          false,
		"https://notapple-push.apple.com.evil/x":            false,
	} {
		if got := AllowedEndpoint(raw); got != want {
			t.Errorf("AllowedEndpoint(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestBuildPayloadDropsLargeCiphertext(t *testing.T) {
	small := BuildPayload("t", 3, "abc")
	if !strings.Contains(string(small), `"ciphertext":"abc"`) {
		t.Fatalf("small payload lost its ciphertext: %s", small)
	}
	big := BuildPayload("t", 3, strings.Repeat("A", 5000))
	if len(big) > maxPayload || strings.Contains(string(big), "ciphertext") {
		t.Fatalf("large payload not reduced: %d bytes", len(big))
	}
}

func TestKeysCreatedOnceWithPrivateMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "vapid.json")
	a, err := LoadOrCreateKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", st.Mode(), err)
	}
	b, err := LoadOrCreateKeys(path)
	if err != nil || a != b {
		t.Fatalf("keys changed on reload: %v", err)
	}
}

type memStore struct {
	mu      sync.Mutex
	subs    []topic.PushSubscription
	deleted []string
}

func (m *memStore) PushSubscriptionsForTopic(context.Context, string, string) ([]topic.PushSubscription, error) {
	return m.subs, nil
}
func (m *memStore) DeletePushSubscriptionByID(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleted = append(m.deleted, id)
	return nil
}

type captureTransport struct {
	status int
	req    *http.Request
	body   []byte
}

func (c *captureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.req = r
	c.body, _ = io.ReadAll(r.Body)
	return &http.Response{StatusCode: c.status, Status: http.StatusText(c.status), Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
}

// decrypt is the browser side of RFC 8291 (aes128gcm, one record).
func decrypt(t *testing.T, body []byte, ua *ecdh.PrivateKey, auth []byte) []byte {
	t.Helper()
	salt, rs, idlen := body[:16], binary.BigEndian.Uint32(body[16:20]), int(body[20])
	if rs != recordSize {
		t.Fatalf("record size %d", rs)
	}
	asPub, err := ecdh.P256().NewPublicKey(body[21 : 21+idlen])
	if err != nil {
		t.Fatal(err)
	}
	shared, err := ua.ECDH(asPub)
	if err != nil {
		t.Fatal(err)
	}
	info := append(append([]byte("WebPush: info\x00"), ua.PublicKey().Bytes()...), asPub.Bytes()...)
	ikm, _ := hkdf.Key(sha256.New, shared, auth, string(info), 32)
	cek, _ := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12)
	block, _ := aes.NewCipher(cek)
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, nonce, body[21+idlen:], nil)
	if err != nil {
		t.Fatalf("browser cannot decrypt push: %v", err)
	}
	plain = bytes.TrimRight(plain, "\x00")
	if len(plain) == 0 || plain[len(plain)-1] != 2 {
		t.Fatal("missing last-record delimiter")
	}
	return plain[:len(plain)-1]
}

func TestSendEncryptsForTheBrowserAndPrunesGoneSubscriptions(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	sub := topic.PushSubscription{ID: "s1", DeviceID: "d1", Endpoint: "https://fcm.googleapis.com/fcm/send/x",
		P256dh: base64.RawURLEncoding.EncodeToString(ua.PublicKey().Bytes()), Auth: base64.RawURLEncoding.EncodeToString(auth)}
	store := &memStore{subs: []topic.PushSubscription{sub}}
	s, err := New(filepath.Join(t.TempDir(), "vapid.json"), "", store)
	if err != nil {
		t.Fatal(err)
	}
	tr := &captureTransport{status: 201}
	s.client.Transport = tr
	payload := BuildPayload("ztask", 7, "Y2lwaGVy")
	s.send(context.Background(), sub, payload)
	if tr.req == nil {
		t.Fatal("nothing sent")
	}
	if len(tr.body) >= 4096 {
		t.Fatalf("push body %d bytes exceeds the 4096-byte service limit", len(tr.body))
	}
	if !strings.HasPrefix(tr.req.Header.Get("Authorization"), "vapid t=") || tr.req.Header.Get("Content-Encoding") != "aes128gcm" || tr.req.Header.Get("Urgency") != "high" {
		t.Fatalf("headers: %v", tr.req.Header)
	}
	var got Payload
	if err := json.Unmarshal(decrypt(t, tr.body, ua, auth), &got); err != nil || got.Topic != "ztask" || got.Sequence != 7 || got.Ciphertext != "Y2lwaGVy" {
		t.Fatalf("decrypted payload %+v %v", got, err)
	}
	if len(store.deleted) != 0 {
		t.Fatal("delivered subscription was deleted")
	}
	tr.status = 410
	s.send(context.Background(), sub, payload)
	if len(store.deleted) != 1 || store.deleted[0] != "s1" {
		t.Fatalf("gone subscription not pruned: %v", store.deleted)
	}
}
