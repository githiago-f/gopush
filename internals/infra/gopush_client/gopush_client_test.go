package gopushclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/githiago-f/gopush/internals/utilz"
)

func TestSSEClientSignsRequestAndResumesFromCursor(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/topics/test-topic/events" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("X-Device-ID") != "device-1" {
			t.Errorf("missing device identity")
		}
		if r.Header.Get("Last-Event-ID") != "7" {
			t.Errorf("expected resume cursor 7, got %q", r.Header.Get("Last-Event-ID"))
		}
		if !utilz.VerifySignature(base64.StdEncoding.EncodeToString(public), r.Header.Get("X-Signature"), r.Method, r.URL.EscapedPath(), r.Header.Get("X-Signature-Timestamp"), r.Header.Get("X-Signature-Nonce"), nil) {
			t.Errorf("invalid signed SSE request")
		}
		if _, err := strconv.ParseInt(r.Header.Get("X-Signature-Timestamp"), 10, 64); err != nil {
			t.Errorf("bad timestamp: %v", err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "retry: 1500\n\nid: 8\nevent: notification\ndata: {\"id\":\"n8\",\"topic_id\":\"test-topic\",\"ciphertext\":\"c8\"}\n\nid: 9\nevent: notification\ndata: {\"id\":\"n9\",\"topic_id\":\"test-topic\",\"ciphertext\":\"c9\"}\n\n")
	}))
	defer server.Close()
	client := New(server.URL, "device-1", private)
	var got []Notification
	err = client.StreamNotifications(context.Background(), "test-topic", 7, func(n Notification) error { got = append(got, n); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Sequence != 8 || got[1].Sequence != 9 {
		t.Fatalf("unexpected streamed notifications: %#v", got)
	}
	if strings.Join([]string{got[0].Ciphertext, got[1].Ciphertext}, ",") != "c8,c9" {
		t.Fatalf("unexpected ciphertexts: %#v", got)
	}
}
