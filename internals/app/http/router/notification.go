package router

import "github.com/gofiber/fiber/v3"

func PushHandler(c fiber.Ctx) error {
	return c.SendString("pushed")
}
