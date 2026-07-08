package config

import (
	"encoding/json"
	"fmt"
	"os"

	"glitchcracker/models"
)

// Load reads appsettings.json from the current directory
func Load() (*models.AppSettings, error) {
	data, err := os.ReadFile("appsettings.json")
	if err != nil {
		return nil, fmt.Errorf("impossible de lire appsettings.json: %w", err)
	}
	var settings models.AppSettings
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("erreur JSON appsettings.json: %w", err)
	}
	// Defaults
	if settings.KeyFinder.MaxConcurrentTasks == 0 {
		settings.KeyFinder.MaxConcurrentTasks = 10000
	}
	if settings.KeyFinder.HttpTimeoutSeconds == 0 {
		settings.KeyFinder.HttpTimeoutSeconds = 10
	}
	// Runtime defaults
	settings.KeyFinder.Mode = "Deep"
	settings.KeyFinder.EnablePaths = true
	settings.KeyFinder.EnableJS = true
	settings.KeyFinder.EnableGIT = true
	settings.KeyFinder.EnableRCE = true
	return &settings, nil
}
