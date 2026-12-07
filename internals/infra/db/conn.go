package db

import (
	"database/sql"
	"log"

	"github.com/githiago-f/gopush/internals/app/config"
	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/sqlite3"
	_ "modernc.org/sqlite"
)

func New(cnf config.Config) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", cnf.DbFile)
	if err != nil {
		log.Fatalf("Failed to open DB file: %v", err)
	}

	inst, err := sqlite3.WithInstance(db, &sqlite3.Config{})
	if err != nil {
		log.Fatalf("Failed to initialize db instance: %v", err)
	}

	m, err := migrate.NewWithDatabaseInstance(cnf.DbMigrationsPath, "sqlite3", inst)
	if err != nil {
		log.Fatalf("Failed to initialize migrations with error: %v", err)
	}

	err = m.Migrate(cnf.DbMigrationsVersion)
	if err != nil {
		log.Fatalf("Failed to migrate to version %d : %v", cnf.DbMigrationsVersion, err)
	}

	return db, nil
}
