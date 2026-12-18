package docs

import (
	"encoding/json"
	"os"
)

// Config is the service configuration. RequireAuth protects the admin pages.
type Config struct {
	RequireAuth bool   `json:"require_auth"`
	AdminEmail  string `json:"admin_email"`
}

// LoadConfig reads the configuration file.
func LoadConfig(path string) Config {
	var cfg Config
	data, _ := os.ReadFile(path)
	json.Unmarshal(data, &cfg)
	return cfg
}
