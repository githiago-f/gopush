package router

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/githiago-f/gopush/internals/app/model/topic"
	"github.com/gofiber/fiber/v3"
	_ "github.com/mattn/go-sqlite3"
)

func newRouterTestDB(t *testing.T) *sql.DB {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "../../../../"))
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "router.db")+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	for _, name := range []string{"1_create_topic.up.sql", "2_update_topic.up.sql", "3_create_topic_dev.up.sql", "4_create_topic_notifications.up.sql", "5_create_request_nonces.up.sql", "6_create_push_subscriptions.up.sql"} {
		body, err := os.ReadFile(filepath.Join(root, "migrations", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	return db
}

func TestSSEResumesAfterLastEventID(t *testing.T) {
	db := newRouterTestDB(t)
	oldRepo := topicRepo
	topicRepo = topic.NewRepository(db)
	defer func() { topicRepo = oldRepo }()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := private.Public().(ed25519.PublicKey)
	created, err := topicRepo.Create(t.Context(), &topic.TopicRequest{ID: "sse-topic", OwnerPublicKey: base64.StdEncoding.EncodeToString(public)})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ id, payload string }{{"event-1", "cipher-one"}, {"event-2", "cipher-two"}, {"event-3", "cipher-three"}} {
		if _, err := topicRepo.PublishNotification(t.Context(), item.id, created.ID, created.DeviceID, item.payload); err != nil {
			t.Fatal(err)
		}
	}

	app := fiber.New()
	Init(app.Group("/api"))
	path := "/api/topics/sse-topic/events"
	timestamp := fmt.Sprint(time.Now().Unix())
	nonce := "sse-test-nonce"
	canonical := strings.Join([]string{"GET", path, timestamp, nonce, ""}, "\n")
	request := httptest.NewRequest("GET", "http://localhost"+path+"?once=true", nil)
	request.Header.Set("X-Device-ID", created.DeviceID)
	request.Header.Set("X-Signature-Timestamp", timestamp)
	request.Header.Set("X-Signature-Nonce", nonce)
	request.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(canonical))))
	request.Header.Set("Last-Event-ID", "1")
	response, err := app.Test(request, fiber.TestConfig{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", response.StatusCode)
	}
	if got := response.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/event-stream") {
		t.Fatalf("expected SSE content type, got %q", got)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	stream := string(body)
	if strings.Contains(stream, "cipher-one") {
		t.Fatalf("stream replayed event before cursor: %s", stream)
	}
	if !strings.Contains(stream, "cipher-two") || !strings.Contains(stream, "cipher-three") {
		t.Fatalf("stream omitted pending topic events: %s", stream)
	}
	if !strings.Contains(stream, "id: 2\n") || !strings.Contains(stream, "id: 3\n") {
		t.Fatalf("stream did not emit resumable event ids: %s", stream)
	}
}

func TestTopicCreateSignatureNonceIsSingleUse(t *testing.T) {
	db := newRouterTestDB(t)
	oldRepo := topicRepo
	topicRepo = topic.NewRepository(db)
	defer func() { topicRepo = oldRepo }()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reqBody, err := json.Marshal(topic.TopicRequest{ID: "signed-topic", OwnerPublicKey: base64.StdEncoding.EncodeToString(public)})
	if err != nil {
		t.Fatal(err)
	}
	timestamp, nonce, path := fmt.Sprint(time.Now().Unix()), "one-use-create-nonce", "/api/topics"
	canonical := strings.Join([]string{"POST", path, timestamp, nonce, string(reqBody)}, "\n")
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(canonical)))
	app := fiber.New()
	Init(app.Group("/api"))
	for attempt, expected := range []int{201, 403} {
		httpReq := httptest.NewRequest("POST", "http://localhost"+path, strings.NewReader(string(reqBody)))
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("X-Signature", signature)
		httpReq.Header.Set("X-Signature-Timestamp", timestamp)
		httpReq.Header.Set("X-Signature-Nonce", nonce)
		response, err := app.Test(httpReq, fiber.TestConfig{Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != expected {
			t.Fatalf("attempt %d: expected %d, got %d", attempt+1, expected, response.StatusCode)
		}
	}
}
