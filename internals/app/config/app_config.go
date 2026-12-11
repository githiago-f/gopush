package config

import (
	"log"

	"github.com/spf13/viper"
)

type Config struct {
	Port     string   `mapstructure:"port"`
	Latest   string   `mapstructure:"latest"`
	Versions []string `mapstructure:"versions"`
	// WebDir, when set, is the built web client (cmd/web/dist) served at "/".
	WebDir string `mapstructure:"web_dir"`
	// VAPIDKeyFile holds the Web Push key pair (created on first start, mode 0600);
	// default: vapid.json next to the database.
	VAPIDKeyFile string `mapstructure:"vapid_key_file"`
	// VAPIDSubject is the contact sent to push services (mailto: or https: URL).
	VAPIDSubject string `mapstructure:"vapid_subject"`

	DB struct {
		File              string `mapstructure:"file_path"`
		MigrationsPath    string `mapstructure:"migrations_path"`
		MigrationsVersion uint   `mapstructure:"migrations_version"`
	} `mapstructure:"db"`

	DSS string `mapstructure:"ee2e.domain-separation-string"`
}

var MainConfig Config

func init() {
	viper.SetConfigType("toml")
	viper.AddConfigPath(".")
	viper.SetConfigName(".conf")

	if err := viper.ReadInConfig(); err != nil {
		log.Printf("SERVERERROR at loading service configuration %v, loading defaults", err)
	}

	if err := viper.Unmarshal(&MainConfig); err != nil {
		log.Printf("SERVERERROR error unmarshalling file %v", err)
	}

	log.Printf("Loaded configuration from toml")
}
