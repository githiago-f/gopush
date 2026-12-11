package middleware

import (
	"log"

	"github.com/githiago-f/gopush/internals/app/http/extract"
	"github.com/gofiber/fiber/v3"
)

func Idempotency(c fiber.Ctx) error {
	failed, key := extract.Idempotency(c)
	if failed != 0 {
		return c.SendString("Idempotency is required")
	}

	log.Printf("Key loaded correctly = %s", key)

	return c.Next()
}
