package gopushclient

import (
	"encoding/json"
	"log"
	"time"

	"github.com/githiago-f/gopush/internals/app/model"
	"github.com/githiago-f/gopush/internals/utilz"
	"github.com/gofiber/fiber/v3/client"
)

var (
	path = "/topics"
	cc   *client.Client
)

func init() {
	cc = client.New()
	cc.SetTimeout(10 * time.Second)
}

func CreateTopic(baseUrl, id string) *model.Topic {
	res, err := cc.Post(baseUrl+path, client.Config{
		Body: utilz.Marshal(model.Topic{Id: id}),
	})

	if err != nil {
		log.Fatalf("Failed to create topic %v", err)
	}

	topic := &model.Topic{}
	json.Unmarshal(res.Body(), topic)

	return topic
}
