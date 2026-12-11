// Package webpush wakes subscribed browsers (Web Push, RFC 8030/8291/8292) when a topic gets
// a notification. The push payload carries the notification's ciphertext, which only the
// browser can decrypt with the topic key; RFC 8291 encrypts it once more for the browser,
// so neither this relay nor the push service ever sees plaintext.
package webpush

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	wp "github.com/SherClockHolmes/webpush-go"
	"github.com/githiago-f/gopush/internals/app/model/topic"
)

const (
	// recordSize keeps the encrypted request body (record + 86-byte header) under the
	// 4096-byte limit of FCM and Apple.
	recordSize = 3072
	// maxPayload is the largest JSON payload that still fits in one record; bigger
	// notifications are announced without their ciphertext (the app fetches them over SSE).
	maxPayload = 2900
	ttlSeconds = 24 * 60 * 60
	// concurrent deliveries across all publishes
	maxInFlight = 16
)

// Push services browsers subscribe with. Subscriptions to anything else are refused, so a
// client cannot make the relay send requests into the LAN (SSRF).
// jmt17.google.com: open-source Chromium builds.
var allowedHosts = []string{"fcm.googleapis.com", "android.googleapis.com", "jmt17.google.com", "updates.push.services.mozilla.com", "web.push.apple.com"}
var allowedSuffixes = []string{".push.apple.com", ".notify.windows.com"}

// AllowedEndpoint reports whether raw is an https URL of a known push service.
func AllowedEndpoint(raw string) bool {
	if len(raw) > 2048 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return false
	}
	if p := u.Port(); p != "" && p != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) != nil {
		return false
	}
	for _, h := range allowedHosts {
		if host == h {
			return true
		}
	}
	for _, s := range allowedSuffixes {
		if strings.HasSuffix(host, s) && len(host) > len(s) {
			return true
		}
	}
	return false
}

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// ValidKeys checks the browser's P-256 public key (uncompressed point) and 16-byte auth secret.
func ValidKeys(p256dh, auth string) bool {
	pub, err := decodeKey(p256dh)
	if err != nil || len(pub) != 65 {
		return false
	}
	if _, err := ecdh.P256().NewPublicKey(pub); err != nil {
		return false
	}
	a, err := decodeKey(auth)
	return err == nil && len(a) == 16
}

type vapidKeys struct {
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

// Store is what the sender needs from the topic repository.
type Store interface {
	PushSubscriptionsForTopic(ctx context.Context, topicID, exceptDeviceID string) ([]topic.PushSubscription, error)
	DeletePushSubscriptionByID(ctx context.Context, id string) error
}

type Sender struct {
	keys    vapidKeys
	subject string
	store   Store
	client  *http.Client
	slots   chan struct{}
}

// LoadOrCreateKeys reads the VAPID key pair from path, creating it (mode 0600) on first use.
func LoadOrCreateKeys(path string) (vapidKeys, error) {
	var k vapidKeys
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		priv, pub, gerr := wp.GenerateVAPIDKeys()
		if gerr != nil {
			return k, gerr
		}
		k = vapidKeys{PublicKey: pub, PrivateKey: priv}
		data, _ := json.Marshal(k)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return k, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return k, err
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			return k, err
		}
		return k, f.Close()
	}
	if err != nil {
		return k, err
	}
	if err := json.Unmarshal(b, &k); err != nil || k.PublicKey == "" || k.PrivateKey == "" {
		return k, fmt.Errorf("invalid VAPID key file %s", path)
	}
	return k, nil
}

func New(keyPath, subject string, store Store) (*Sender, error) {
	k, err := LoadOrCreateKeys(keyPath)
	if err != nil {
		return nil, err
	}
	if subject == "" {
		subject = "mailto:gopush@example.com"
	}
	return &Sender{
		keys:    k,
		subject: subject,
		store:   store,
		slots:   make(chan struct{}, maxInFlight),
		client: &http.Client{
			Timeout: 15 * time.Second,
			// a push service never needs a redirect; following one would defeat the allow-list
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (s *Sender) PublicKey() string { return s.keys.PublicKey }

// Payload is what the service worker receives.
type Payload struct {
	V          int    `json:"v"`
	Topic      string `json:"topic"`
	Sequence   int64  `json:"seq"`
	Ciphertext string `json:"ciphertext,omitempty"`
}

// BuildPayload drops the ciphertext when it would not fit in one push message.
func BuildPayload(topicID string, sequence int64, ciphertext string) []byte {
	b, _ := json.Marshal(Payload{V: 1, Topic: topicID, Sequence: sequence, Ciphertext: ciphertext})
	if len(b) > maxPayload {
		b, _ = json.Marshal(Payload{V: 1, Topic: topicID, Sequence: sequence})
	}
	return b
}

// Notify delivers in the background to every subscription of the topic except the sender's.
func (s *Sender) Notify(topicID, senderDeviceID string, sequence int64, ciphertext string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		subs, err := s.store.PushSubscriptionsForTopic(ctx, topicID, senderDeviceID)
		if err != nil {
			log.Printf("webpush: list subscriptions of %s: %v", topicID, err)
			return
		}
		payload := BuildPayload(topicID, sequence, ciphertext)
		var wg sync.WaitGroup
		for _, sub := range subs {
			s.slots <- struct{}{}
			wg.Add(1)
			go func(sub topic.PushSubscription) {
				defer wg.Done()
				defer func() { <-s.slots }()
				s.send(ctx, sub, payload)
			}(sub)
		}
		wg.Wait() // keep ctx alive until every delivery is done
	}()
}

func (s *Sender) send(ctx context.Context, sub topic.PushSubscription, payload []byte) {
	if !AllowedEndpoint(sub.Endpoint) { // stored before an allow-list change
		_ = s.store.DeletePushSubscriptionByID(ctx, sub.ID)
		return
	}
	resp, err := wp.SendNotificationWithContext(ctx, payload, &wp.Subscription{
		Endpoint: sub.Endpoint,
		Keys:     wp.Keys{P256dh: sub.P256dh, Auth: sub.Auth},
	}, &wp.Options{
		HTTPClient:      s.client,
		RecordSize:      recordSize,
		Subscriber:      s.subject,
		TTL:             ttlSeconds,
		Urgency:         wp.UrgencyHigh,
		VAPIDPublicKey:  s.keys.PublicKey,
		VAPIDPrivateKey: s.keys.PrivateKey,
		VapidExpiration: time.Now().Add(time.Hour),
	})
	if err != nil {
		log.Printf("webpush: device %s: %v", sub.DeviceID, err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		// the browser unsubscribed or the subscription expired
		_ = s.store.DeletePushSubscriptionByID(ctx, sub.ID)
		log.Printf("webpush: device %s: subscription gone (%d), removed", sub.DeviceID, resp.StatusCode)
	default:
		log.Printf("webpush: device %s: push service answered %s: %s", sub.DeviceID, resp.Status, strings.TrimSpace(string(body)))
	}
}
