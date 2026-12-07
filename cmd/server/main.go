package main

import (
	"log"

	"github.com/githiago-f/gopush/internals/app/config"
	"github.com/githiago-f/gopush/internals/app/http/router"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/spf13/viper"
)

var cfg config.Config

func loadConfig() {
	viper.SetConfigType("toml")
	viper.AddConfigPath(".")
	viper.SetConfigName(".conf")

	if err := viper.ReadInConfig(); err != nil {
		log.Printf("SERVERERROR at loading service configuration %v, loading defaults", err)
	}

	if err := viper.Unmarshal(&cfg); err != nil {
		log.Printf("SERVERERROR error unmarshalling file %v", err)
	}

	log.Printf("Loaded configuration from toml")
}

func main() {
	log.SetFlags(log.LstdFlags)
	log.SetPrefix("[gopush] ")

	loadConfig()
	app := fiber.New()

	app.Use(recover.New())

	api := app.Group("/api")
	router.Init(api)

	log.Fatal(app.Listen(":" + cfg.Port))
}
