package router

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/githiago-f/gopush/internals/app/model/topic"
	"github.com/gofiber/fiber/v3"
)

// Open streams outlive their handler: whatever other requests arrive meanwhile, each one
// must keep delivering its own topic only.
func TestConcurrentStreamsKeepTheirTopic(t *testing.T) {
	db := newRouterTestDB(t)
	oldRepo := topicRepo
	topicRepo = topic.NewRepository(db)
	defer func() { topicRepo = oldRepo }()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	Init(app.Group("/api"))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(listener, fiber.ListenConfig{DisableStartupMessage: true}) }()
	defer func() { _ = app.ShutdownWithTimeout(time.Second) }()

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const streams = 4
	devices := map[string]string{}
	for i := range streams {
		created, err := topicRepo.Create(ctx, &topic.TopicRequest{ID: fmt.Sprintf("topic-%d", i), OwnerPublicKey: base64.StdEncoding.EncodeToString(public)})
		if err != nil {
			t.Fatal(err)
		}
		devices[created.ID] = created.DeviceID
	}
	type result struct {
		topic, data string
		err         error
	}
	results := make(chan result, streams)
	opened := make(chan struct{}, streams)
	for id, device := range devices {
		go func() {
			path := "/api/topics/" + id + "/events"
			stamp, nonce := fmt.Sprint(time.Now().Unix()), "nonce-"+id
			req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+listener.Addr().String()+path, nil)
			req.Header.Set("X-Device-ID", device)
			req.Header.Set("X-Signature-Timestamp", stamp)
			req.Header.Set("X-Signature-Nonce", nonce)
			req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(strings.Join([]string{"GET", path, stamp, nonce, ""}, "\n")))))
			res, err := http.DefaultClient.Do(req)
			opened <- struct{}{}
			if err != nil {
				results <- result{id, "", err}
				return
			}
			defer res.Body.Close()
			if res.StatusCode != 200 {
				results <- result{id, "", fmt.Errorf("status %d", res.StatusCode)}
				return
			}
			scanner := bufio.NewScanner(res.Body)
			for scanner.Scan() {
				if data, ok := strings.CutPrefix(scanner.Text(), "data: "); ok {
					results <- result{id, data, nil}
					return
				}
			}
			results <- result{id, "", fmt.Errorf("stream ended: %v", scanner.Err())}
		}()
	}
	for range streams {
		<-opened
	}
	// later requests reuse the buffers of the handlers that returned
	for range 50 {
		res, err := http.Get("http://" + listener.Addr().String() + "/api/topics/other-9/events")
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}
	for id, device := range devices {
		if _, err := topicRepo.PublishNotification(ctx, "event-"+id, id, device, "cipher-"+id); err != nil {
			t.Fatal(err)
		}
	}
	for range streams {
		r := <-results
		if r.err != nil {
			t.Errorf("%s: %v", r.topic, r.err)
		} else if !strings.Contains(r.data, "cipher-"+r.topic) {
			t.Errorf("stream of %s delivered %s", r.topic, r.data)
		}
	}
}
