package router

import (
	"github.com/githiago-f/gopush/internals/app/model/topic"
	"github.com/githiago-f/gopush/internals/infra/webpush"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
)

// PushNotifier wakes subscribed browsers after a notification is stored.
type PushNotifier interface {
	PublicKey() string
	Notify(topicID, senderDeviceID string, sequence int64, ciphertext string)
}

var pushNotifier PushNotifier

// SetPushNotifier enables Web Push (nil disables it).
func SetPushNotifier(n PushNotifier) { pushNotifier = n }

func vapidPublicKey(c fiber.Ctx) error {
	if pushNotifier == nil {
		return c.Status(503).JSON(fiber.Map{"errors": "Web Push is not configured"})
	}
	return c.JSON(fiber.Map{"public_key": pushNotifier.PublicKey()})
}

// activeSignedDevice authenticates the request as an active device of the path's topic.
func activeSignedDevice(c fiber.Ctx) (*topic.TopicDevice, error) {
	device, err := topicRepo.FindDeviceByID(c.Context(), c.Get("X-Device-ID"))
	if err != nil || device.TopicID != c.Params("topicId") || device.RevokedAt != nil {
		return nil, c.Status(401).JSON(fiber.Map{"errors": "Unknown or revoked device"})
	}
	if !checkSignature(device.PublicKey, c) {
		return nil, c.Status(403).JSON(fiber.Map{"errors": "Cannot validate signature"})
	}
	return device, nil
}

func subscribePush(c fiber.Ctx) error {
	device, resp := activeSignedDevice(c)
	if device == nil {
		return resp
	}
	if pushNotifier == nil {
		return c.Status(503).JSON(fiber.Map{"errors": "Web Push is not configured"})
	}
	var req topic.PushSubscriptionRequest
	if err := c.Bind().Body(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"errors": "Invalid body"})
	}
	if !webpush.AllowedEndpoint(req.Endpoint) {
		return c.Status(400).JSON(fiber.Map{"errors": "Push endpoint is not a known push service"})
	}
	if !webpush.ValidKeys(req.Keys.P256dh, req.Keys.Auth) {
		return c.Status(400).JSON(fiber.Map{"errors": "Invalid subscription keys"})
	}
	s := &topic.PushSubscription{ID: uuid.NewString(), TopicID: device.TopicID, DeviceID: device.ID, Endpoint: req.Endpoint, P256dh: req.Keys.P256dh, Auth: req.Keys.Auth}
	switch err := topicRepo.UpsertPushSubscription(c.Context(), s); err {
	case nil:
		return c.Status(201).JSON(fiber.Map{"topic_id": device.TopicID, "device_id": device.ID})
	case topic.ErrTooManySubscriptions:
		return c.Status(409).JSON(fiber.Map{"errors": err.Error()})
	case topic.ErrDeviceNotFound:
		return c.Status(401).JSON(fiber.Map{"errors": "Unknown or revoked device"})
	default:
		return c.Status(500).JSON(fiber.Map{"errors": "Could not save subscription"})
	}
}

func unsubscribePush(c fiber.Ctx) error {
	device, resp := activeSignedDevice(c)
	if device == nil {
		return resp
	}
	var req topic.DeletePushSubscriptionRequest
	if err := c.Bind().Body(&req); err != nil || req.Endpoint == "" {
		return c.Status(400).JSON(fiber.Map{"errors": "Invalid body"})
	}
	if err := topicRepo.DeletePushSubscription(c.Context(), device.ID, req.Endpoint); err != nil {
		return c.Status(500).JSON(fiber.Map{"errors": "Could not delete subscription"})
	}
	return c.SendStatus(204)
}

// Repository exposes the topic store (the Web Push sender lists and prunes subscriptions).
func Repository() *topic.Repository { return topicRepo }
