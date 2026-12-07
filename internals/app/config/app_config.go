package config

type Config struct {
	Port     string   `mapstructure:"port"`
	Latest   string   `mapstructure:"latest"`
	Versions []string `mapstructure:"versions"`

	DbFile              string `mapstructure:"db.file-path"`
	DbMigrationsPath    string `mapstructure:"db.migrations-path"`
	DbMigrationsVersion uint   `mapstructure:"db.migrations-version"`

	DSS string `mapstructure:"ee2e.domain-separation-string"`
}
