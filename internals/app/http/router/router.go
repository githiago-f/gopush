package router

import (
	"github.com/gofiber/fiber/v3"
)

func Init(r fiber.Router) {
	r.Post("/topics", createTopic)
	r.Post("/topics/:topicId/invites", inviteTopic)
	r.Post("/topics/:topicId/devices", registerDevice)
	r.Post("/topics/:topicId/notifications", publishNotification)
	r.Get("/topics/:topicId/events", streamNotifications)
	r.Get("/push/vapid-public-key", vapidPublicKey)
	r.Post("/topics/:topicId/push-subscriptions", subscribePush)
	r.Delete("/topics/:topicId/push-subscriptions", unsubscribePush)
}
