package main

import (
	"log"
	"path/filepath"
	"strings"

	"github.com/githiago-f/gopush/internals/app/config"
	"github.com/githiago-f/gopush/internals/app/http/router"
	"github.com/githiago-f/gopush/internals/infra/webpush"
	"github.com/go-playground/validator/v10"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/gofiber/fiber/v3/middleware/static"
)

type structValidator struct {
	validate *validator.Validate
}

func (v *structValidator) Validate(out any) error {
	return v.validate.Struct(out)
}

// The web client and the API share one origin, so no CORS is offered: other sites cannot
// call the API from a browser.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; worker-src 'self'; manifest-src 'self'; font-src 'self'; object-src 'none'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func securityHeaders(c fiber.Ctx) error {
	c.Set("Content-Security-Policy", contentSecurityPolicy)
	c.Set("X-Content-Type-Options", "nosniff")
	c.Set("X-Frame-Options", "DENY")
	c.Set("Referrer-Policy", "no-referrer")
	c.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	c.Set("Cross-Origin-Opener-Policy", "same-origin")
	c.Set("Cross-Origin-Resource-Policy", "same-origin")
	p := c.Path()
	// the service worker and the page must be revalidated so updates reach installed apps
	if p == "/" || p == "/index.html" || p == "/sw.js" || p == "/manifest.webmanifest" || strings.HasPrefix(p, "/api/") {
		c.Set("Cache-Control", "no-cache")
	}
	return c.Next()
}

func main() {
	log.SetFlags(log.LstdFlags)

	app := fiber.New(fiber.Config{
		StructValidator: &structValidator{validate: validator.New()},
		BodyLimit:       128 << 10,
	})

	app.Use(recover.New())
	app.Use(securityHeaders)

	keyPath := config.MainConfig.VAPIDKeyFile
	if keyPath == "" {
		keyPath = filepath.Join(filepath.Dir(config.MainConfig.DB.File), "vapid.json")
	}
	if sender, err := webpush.New(keyPath, config.MainConfig.VAPIDSubject, router.Repository()); err != nil {
		log.Printf("Web Push disabled: %v", err)
	} else {
		router.SetPushNotifier(sender)
		log.Printf("Web Push enabled (VAPID key in %s)", keyPath)
	}

	api := app.Group("/api")
	router.Init(api)

	// same origin as the API: the web client calls location.origin + /api
	if dir := config.MainConfig.WebDir; dir != "" {
		log.Printf("Serving web client from %s", dir)
		app.Get("/manifest.webmanifest", func(c fiber.Ctx) error {
			if err := c.SendFile(filepath.Join(dir, "manifest.webmanifest")); err != nil {
				return err
			}
			c.Set("Content-Type", "application/manifest+json")
			return nil
		})
		app.Get("/*", static.New(dir))
	}

	log.Fatal(app.Listen(":" + config.MainConfig.Port))
}
