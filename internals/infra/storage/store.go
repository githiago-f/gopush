package storage

import (
	"log"
	"os"
)

func Exists(path string) bool {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return true
		}
	}

	return false
}

func Save(path string, data []byte) {
	if err := os.WriteFile(path, data, 0600); err != nil {
		log.Fatalf("Failed to save file: %v", err)
	}
}

func Read(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("Failed to read file: %v", err)
	}

	return data
}
