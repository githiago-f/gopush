package router

import (
	"crypto/rand"
	"strings"

	"github.com/gofiber/fiber/v3"
)

var topics []string

func init() {
	topics = make([]string, 32)
}

func createTopic(c fiber.Ctx) error {
	topicNum := c.Query("topic-name", rand.Text())
	topics = append(topics, "topic-"+topicNum)

	return c.SendString(strings.Join(topics, "\n"))
}
