package router

import "github.com/gofiber/fiber/v3"

func Init(r fiber.Router) {
	r.Post("/topics", createTopic)
}
