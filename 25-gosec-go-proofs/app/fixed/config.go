package docs

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config is the service configuration. RequireAuth protects the admin pages.
type Config struct {
	RequireAuth bool   `json:"require_auth"`
	AdminEmail  string `json:"admin_email"`
}

// LoadConfig reads the configuration file and fails closed: a file that cannot be read or
// parsed is an error, and the defaults keep authentication on.
func LoadConfig(path string) (Config, error) {
	cfg := Config{RequireAuth: true}
	data, err := os.ReadFile(path) // #nosec G304 -- the path comes from the service's own flags, not from users
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{RequireAuth: true}, fmt.Errorf("parse config: %w", err)
	}
	return cfg, nil
}
