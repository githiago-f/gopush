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
}
