package errors

import (
	"errors"

	"github.com/go-playground/validator/v10"
	"github.com/gofiber/fiber/v3"
)

func Validate(c fiber.Ctx, err error) error {
	var validationErrors validator.ValidationErrors
	if errors.As(err, &validationErrors) {
		out := make([]fiber.Map, 0, len(validationErrors))
		for _, e := range validationErrors {
			// e.Field() - field name, e.Tag() - failed rule,
			// e.Param() - rule parameter, e.Value() - invalid value
			out = append(out, fiber.Map{
				"field": e.Field(),
				"rule":  e.Tag(),
			})
		}
		return c.Status(fiber.StatusBadRequest).
			JSON(fiber.Map{"errors": out})
	}

	return c.Status(fiber.StatusUnprocessableEntity).
		JSON(fiber.Map{"errors": "Invalid body format"})
}
