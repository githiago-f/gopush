package router

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/githiago-f/gopush/internals/app/model/topic"
	"github.com/githiago-f/gopush/internals/infra/db"
	"github.com/githiago-f/gopush/internals/utilz"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
)

var topicRepo = topic.NewRepository(db.New())

// maxCiphertextLen bounds one notification (base64url of nonce + ciphertext + tag).
const maxCiphertextLen = 64 << 10

var topicIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type Signature struct {
	Signature string `header:"X-Signature"`
	Timestamp string `header:"X-Signature-Timestamp"`
	Nonce     string `header:"X-Signature-Nonce"`
}

func checkSignature(pub string, c fiber.Ctx) bool {
	sig := new(Signature)
	if c.Bind().Header(sig) != nil {
		return false
	}
	stamp, err := strconv.ParseInt(sig.Timestamp, 10, 64)
	if err != nil || sig.Nonce == "" || time.Since(time.Unix(stamp, 0)) > 5*time.Minute || time.Until(time.Unix(stamp, 0)) > 5*time.Minute {
		return false
	}
	if !utilz.VerifySignature(pub, sig.Signature, c.Method(), c.Path(), sig.Timestamp, sig.Nonce, c.BodyRaw()) {
		return false
	}
	return topicRepo.ConsumeNonce(c.Context(), sig.Nonce, time.Unix(stamp, 0).Add(10*time.Minute)) == nil
}

func validPublicKey(encoded string) bool {
	b, err := base64.StdEncoding.DecodeString(encoded)
	return err == nil && len(b) == ed25519.PublicKeySize
}

func createTopic(c fiber.Ctx) error {
	var req topic.TopicRequest
	if err := c.Bind().Body(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"errors": "Invalid body"})
	}
	if !topicIDPattern.MatchString(req.ID) || !validPublicKey(req.OwnerPublicKey) {
		return c.Status(400).JSON(fiber.Map{"errors": "Invalid topic ID or public key"})
	}
	if !checkSignature(req.OwnerPublicKey, c) {
		return c.Status(403).JSON(fiber.Map{"errors": "Cannot validate signature"})
	}
	t, err := topicRepo.Create(c.Context(), &req)
	if err != nil {
		return c.Status(409).JSON(fiber.Map{"errors": "Topic already exists or could not be created"})
	}
	return c.Status(201).JSON(topic.TopicResponse{ID: t.ID, DeviceID: t.DeviceID, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt})
}

func inviteTopic(c fiber.Ctx) error {
	ctx := c.Context()
	topicID := c.Params("topicId")
	device, err := topicRepo.FindDeviceByID(ctx, c.Get("X-Device-ID"))
	if err != nil || device.TopicID != topicID || device.RevokedAt != nil {
		return c.Status(401).JSON(fiber.Map{"errors": "Unknown or revoked device"})
	}
	if !checkSignature(device.PublicKey, c) {
		return c.Status(403).JSON(fiber.Map{"errors": "Cannot validate signature"})
	}
	code := utilz.GenerateAccessCode()
	now := time.Now().UTC()
	i := &topic.DeviceInvite{ID: uuid.NewString(), TopicID: topicID, CreatedByDeviceID: device.ID, CodeHash: hashAccessCode(code), ExpiresAt: now.Add(15 * time.Minute)}
	if err := topicRepo.CreateInvite(ctx, i); err != nil {
		return c.Status(404).JSON(fiber.Map{"errors": "Topic device not found"})
	}
	return c.Status(201).JSON(topic.CreateInviteResponse{AccessCode: code, ExpiresAt: i.ExpiresAt})
}

func registerDevice(c fiber.Ctx) error {
	topicID := c.Params("topicId")
	var req topic.RegisterDeviceRequest
	if err := c.Bind().Body(&req); err != nil || !validPublicKey(req.PublicKey) {
		return c.Status(400).JSON(fiber.Map{"errors": "Invalid registration request"})
	}
	d := &topic.TopicDevice{ID: uuid.NewString(), TopicID: topicID, PublicKey: req.PublicKey}
	err := topicRepo.ConsumeInvite(c.Context(), topicID, hashAccessCode(req.AccessCode), d)
	if err != nil {
		return c.Status(403).JSON(fiber.Map{"errors": "Invalid or expired invite"})
	}
	registered, err := topicRepo.FindDeviceByID(c.Context(), d.ID)
	if err != nil {
		return c.Status(500).JSON(fiber.Map{"errors": "Device registered but could not be read"})
	}
	return c.Status(201).JSON(registered)
}

func publishNotification(c fiber.Ctx) error {
	topicID := c.Params("topicId")
	device, err := topicRepo.FindDeviceByID(c.Context(), c.Get("X-Device-ID"))
	if err != nil || device.TopicID != topicID || device.RevokedAt != nil {
		return c.Status(401).JSON(fiber.Map{"errors": "Unknown or revoked device"})
	}
	if !checkSignature(device.PublicKey, c) {
		return c.Status(403).JSON(fiber.Map{"errors": "Cannot validate signature"})
	}
	var req topic.PublishNotificationRequest
	if err := c.Bind().Body(&req); err != nil || strings.TrimSpace(req.Ciphertext) == "" {
		return c.Status(400).JSON(fiber.Map{"errors": "Invalid notification ciphertext"})
	}
	if _, err := base64.RawURLEncoding.DecodeString(req.Ciphertext); err != nil {
		return c.Status(400).JSON(fiber.Map{"errors": "Notification ciphertext must be base64url"})
	}
	if len(req.Ciphertext) > maxCiphertextLen {
		return c.Status(413).JSON(fiber.Map{"errors": "Notification is too large"})
	}
	id := uuid.NewString()
	sequence, err := topicRepo.PublishNotification(c.Context(), id, topicID, device.ID, req.Ciphertext)
	if err != nil {
		return c.Status(500).JSON(fiber.Map{"errors": "Could not publish notification"})
	}
	if pushNotifier != nil {
		pushNotifier.Notify(topicID, device.ID, sequence, req.Ciphertext)
	}
	return c.Status(202).JSON(fiber.Map{"id": id, "topic_id": topicID, "sequence": sequence})
}

func streamNotifications(c fiber.Ctx) error {
	topicID := c.Params("topicId")
	device, err := topicRepo.FindDeviceByID(c.Context(), c.Get("X-Device-ID"))
	if err != nil || device.TopicID != topicID || device.RevokedAt != nil {
		return c.Status(401).JSON(fiber.Map{"errors": "Unknown or revoked device"})
	}
	if !checkSignature(device.PublicKey, c) {
		return c.Status(403).JSON(fiber.Map{"errors": "Cannot validate signature"})
	}
	// Fiber reuses the request's buffers once the handler returns, while the stream goes on:
	// keep the topic from the database, never the one from c.Params.
	topicID = device.TopicID
	after := int64(0)
	once := c.Query("once") == "true"
	if raw := c.Get("Last-Event-ID"); raw != "" {
		var err error
		after, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || after < 0 {
			return c.Status(400).JSON(fiber.Map{"errors": "Last-Event-ID must be a non-negative topic sequence"})
		}
	}
	c.Set("Content-Type", "text/event-stream")
	c.Set("Cache-Control", "no-cache, no-transform")
	c.Set("Connection", "keep-alive")
	c.Set("X-Accel-Buffering", "no")
	return c.SendStreamWriter(func(w *bufio.Writer) {
		if _, err := fmt.Fprint(w, "retry: 1500\n\n"); err != nil || w.Flush() != nil {
			return
		}
		poll := time.NewTicker(time.Second)
		defer poll.Stop()
		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()
		for {
			active, err := topicRepo.FindDeviceByID(context.Background(), device.ID)
			if err != nil || active.RevokedAt != nil {
				_, _ = fmt.Fprint(w, "event: revoked\ndata: {}\n\n")
				_ = w.Flush()
				return
			}
			items, err := topicRepo.NotificationsAfter(context.Background(), topicID, after, 100)
			if err != nil {
				_, _ = fmt.Fprint(w, "event: error\ndata: {}\n\n")
				_ = w.Flush()
				return
			}
			for _, notification := range items {
				data, err := json.Marshal(notification)
				if err != nil {
					return
				}
				if _, err := fmt.Fprintf(w, "id: %d\nevent: notification\ndata: %s\n\n", notification.Sequence, data); err != nil || w.Flush() != nil {
					return
				}
				after = notification.Sequence
			}
			if once {
				return
			}
			if len(items) > 0 {
				continue
			}
			select {
			case <-poll.C:
			case <-heartbeat.C:
				if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil || w.Flush() != nil {
					return
				}
			}
		}
	})
}

func hashAccessCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}
