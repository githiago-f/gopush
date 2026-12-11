package main

import (
	"errors"
	"log"

	"github.com/githiago-f/gopush/internals/app/config"
	"github.com/githiago-f/gopush/internals/infra/db"
	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/sqlite3"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	_ "github.com/mattn/go-sqlite3"
)

func main() {
	db := db.New()
	inst, err := sqlite3.WithInstance(db, &sqlite3.Config{})
	if err != nil {
		db.Close()
		log.Fatalf("Failed to initialize db instance: %v", err)
	}

	log.Printf("Db migrations path loaded = %s", config.MainConfig.DB.MigrationsPath)
	m, err := migrate.NewWithDatabaseInstance(config.MainConfig.DB.MigrationsPath, "sqlite3", inst)
	if err != nil {
		db.Close()
		log.Fatalf("Failed to initialize migrations with error: %v", err)
	}

	err = m.Up()
	if err != nil && !errors.Is(err, migrate.ErrNoChange) {
		db.Close()
		log.Fatalf("Failed to migrate up: %v", err)
	}
	if errors.Is(err, migrate.ErrNoChange) {
		log.Printf("Database schema is already up to date")
	}
}
