package main

import (
	"log"

	"github.com/githiago-f/gopush/internals/app/config"
	"github.com/githiago-f/gopush/internals/app/http/router"
	"github.com/go-playground/validator/v10"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/gofiber/fiber/v3/middleware/static"
)

type structValidator struct {
	validate *validator.Validate
}

func (v *structValidator) Validate(out any) error {
	return v.validate.Struct(out)
}

func main() {
	log.SetFlags(log.LstdFlags)

	app := fiber.New(fiber.Config{
		StructValidator: &structValidator{validate: validator.New()},
	})

	app.Use(recover.New())
	app.Use(cors.New(cors.Config{AllowOrigins: []string{"*"}, AllowMethods: []string{"GET", "POST", "OPTIONS"}, AllowHeaders: []string{"Content-Type", "X-Signature", "X-Signature-Timestamp", "X-Signature-Nonce", "X-Device-ID", "Last-Event-ID"}}))

	api := app.Group("/api")
	router.Init(api)

	// same origin as the API: the web client calls location.origin + /api by default
	if dir := config.MainConfig.WebDir; dir != "" {
		log.Printf("Serving web client from %s", dir)
		app.Get("/*", static.New(dir))
	}

	log.Fatal(app.Listen(":" + config.MainConfig.Port))
}
