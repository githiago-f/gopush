package utilz

import (
	"encoding/json"
	"log"
)

func Marshal(payload any) []byte {
	body, err := json.Marshal(payload)
	if err != nil {
		log.Fatalf("Cannot parse json object: %v", err)
	}

	return body
}
