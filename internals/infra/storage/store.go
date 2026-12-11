package storage

import (
	"log"
	"os"
	"path/filepath"
)

func Exists(path string) bool {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return false
		}
	}

	return false
}

func Save(path string, data []byte) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		log.Fatalf("Failed to create key directory: %v", err)
	}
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
