package router

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githiago-f/gopush/internals/app/model/topic"
	"github.com/gofiber/fiber/v3"
)

type fakeNotifier struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeNotifier) PublicKey() string { return "test-vapid-key" }
func (f *fakeNotifier) Notify(topicID, sender string, seq int64, ciphertext string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("%s|%s|%d|%s", topicID, sender, seq, ciphertext))
}

var nonceCounter int

func signedRequest(t *testing.T, app *fiber.App, priv ed25519.PrivateKey, deviceID, method, path string, body any) (int, string) {
	t.Helper()
	raw := []byte{}
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	nonceCounter++
	ts, nonce := fmt.Sprint(time.Now().Unix()), fmt.Sprintf("push-nonce-%d", nonceCounter)
	sig := ed25519.Sign(priv, []byte(strings.Join([]string{method, path, ts, nonce, string(raw)}, "\n")))
	req := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Device-ID", deviceID)
	req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(sig))
	req.Header.Set("X-Signature-Timestamp", ts)
	req.Header.Set("X-Signature-Nonce", nonce)
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, b.String()
}

func browserKeys(t *testing.T) topic.PushSubscriptionKeys {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	return topic.PushSubscriptionKeys{P256dh: base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), Auth: base64.RawURLEncoding.EncodeToString(auth)}
}

func TestPushSubscriptionsAndNotifyOnPublish(t *testing.T) {
	db := newRouterTestDB(t)
	oldRepo, oldNotifier := topicRepo, pushNotifier
	topicRepo = topic.NewRepository(db)
	fake := &fakeNotifier{}
	pushNotifier = fake
	defer func() { topicRepo, pushNotifier = oldRepo, oldNotifier }()

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	created, err := topicRepo.Create(t.Context(), &topic.TopicRequest{ID: "push-topic", OwnerPublicKey: base64.StdEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	Init(app.Group("/api"))
	path := "/api/topics/push-topic/push-subscriptions"
	keys := browserKeys(t)

	if code, body := signedRequest(t, app, priv, created.DeviceID, "POST", path, topic.PushSubscriptionRequest{Endpoint: "https://192.168.0.1/admin", Keys: keys}); code != 400 {
		t.Fatalf("LAN endpoint must be refused (SSRF), got %d %s", code, body)
	}
	if code, _ := signedRequest(t, app, priv, created.DeviceID, "POST", path, topic.PushSubscriptionRequest{Endpoint: "https://fcm.googleapis.com/fcm/send/abc", Keys: topic.PushSubscriptionKeys{P256dh: "AAAA", Auth: keys.Auth}}); code != 400 {
		t.Fatalf("invalid keys must be refused, got %d", code)
	}
	endpoint := "https://fcm.googleapis.com/fcm/send/abc"
	for i := 0; i < 2; i++ { // idempotent
		if code, body := signedRequest(t, app, priv, created.DeviceID, "POST", path, topic.PushSubscriptionRequest{Endpoint: endpoint, Keys: keys}); code != 201 {
			t.Fatalf("subscribe: %d %s", code, body)
		}
	}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	if code, _ := signedRequest(t, app, otherPriv, created.DeviceID, "POST", path, topic.PushSubscriptionRequest{Endpoint: endpoint, Keys: keys}); code != 403 {
		t.Fatalf("wrong key must be refused, got %d", code)
	}
	subs, err := topicRepo.PushSubscriptionsForTopic(t.Context(), "push-topic", "")
	if err != nil || len(subs) != 1 {
		t.Fatalf("expected 1 subscription, got %v %v", subs, err)
	}
	// the sender's own subscriptions are skipped
	if own, _ := topicRepo.PushSubscriptionsForTopic(t.Context(), "push-topic", created.DeviceID); len(own) != 0 {
		t.Fatalf("sender's subscription must be excluded: %v", own)
	}

	code, body := signedRequest(t, app, priv, created.DeviceID, "POST", "/api/topics/push-topic/notifications", map[string]string{"ciphertext": "Y2lwaGVy"})
	if code != 202 || !strings.Contains(body, `"sequence":1`) {
		t.Fatalf("publish: %d %s", code, body)
	}
	if len(fake.calls) != 1 || fake.calls[0] != "push-topic|"+created.DeviceID+"|1|Y2lwaGVy" {
		t.Fatalf("notifier calls: %v", fake.calls)
	}

	if code, _ := signedRequest(t, app, priv, created.DeviceID, "DELETE", path, topic.DeletePushSubscriptionRequest{Endpoint: endpoint}); code != 204 {
		t.Fatalf("unsubscribe: %d", code)
	}
	if subs, _ := topicRepo.PushSubscriptionsForTopic(t.Context(), "push-topic", ""); len(subs) != 0 {
		t.Fatalf("subscription not deleted: %v", subs)
	}

	// revoked devices cannot subscribe
	if err := topicRepo.RevokeDevice(t.Context(), created.DeviceID); err != nil {
		t.Fatal(err)
	}
	if code, _ := signedRequest(t, app, priv, created.DeviceID, "POST", path, topic.PushSubscriptionRequest{Endpoint: endpoint, Keys: keys}); code != 401 {
		t.Fatalf("revoked device must be refused, got %d", code)
	}
}

func TestVAPIDPublicKey(t *testing.T) {
	old := pushNotifier
	defer func() { pushNotifier = old }()
	app := fiber.New()
	Init(app.Group("/api"))
	pushNotifier = nil
	resp, _ := app.Test(httptest.NewRequest("GET", "/api/push/vapid-public-key", nil))
	if resp.StatusCode != 503 {
		t.Fatalf("expected 503 without push, got %d", resp.StatusCode)
	}
	pushNotifier = &fakeNotifier{}
	resp, _ = app.Test(httptest.NewRequest("GET", "/api/push/vapid-public-key", nil))
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}
