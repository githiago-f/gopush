package db

import (
	"database/sql"
	"log"

	"github.com/githiago-f/gopush/internals/app/config"
	_ "github.com/mattn/go-sqlite3"
)

func New() *sql.DB {
	db, err := sql.Open("sqlite3", config.MainConfig.DB.File)
	if err != nil {
		log.Fatalf("Failed to open DB file: %v", err)
	}

	db.SetMaxIdleConns(1)
	db.SetMaxOpenConns(1)

	if err := db.Ping(); err != nil {
		db.Close()
		log.Fatalf("Failed to ping database: %v", err)
	}
	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		db.Close()
		log.Fatalf("Failed to enable SQLite foreign keys: %v", err)
	}

	return db
}
