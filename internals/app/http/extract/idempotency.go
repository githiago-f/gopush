package extract

import (
	"log"

	"github.com/githiago-f/gopush/internals/app/errors"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/extractors"
)

func Idempotency(c fiber.Ctx) (errors.InternalErrors, string) {
	keyExtractor := extractors.Chain(
		extractors.FromHeader("X-Idempotency-Key"),
		extractors.FromQuery("ikey"),
		extractors.FromCookie("IdempotencyKey"),
	)

	res, err := extractors.Resolve(keyExtractor, c)
	if err != nil {
		log.Printf("CLIENTERROR parsing idempotency key - %v", err)
		return errors.IdempotencyKeyRequired, ""
	}

	return 0, res.Value
}
