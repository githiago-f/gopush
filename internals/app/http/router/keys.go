package router

import "github.com/gofiber/fiber/v3"

func UploadKeysHandler(c fiber.Ctx) error {
	return c.SendString("")
}
