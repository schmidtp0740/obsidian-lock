// Package config handles the .obsidian-lock.yaml configuration file.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/schmidtp0740/obsidian-lock/internal/onepassword"
)

const ConfigFileName = ".obsidian-lock.yaml"

// Config holds all obsidian-lock settings.
type Config struct {
	VaultDir      string             `yaml:"vault_dir"`
	EncryptedFile string             `yaml:"encrypted_file"`
	RepoDir       string             `yaml:"repo_dir"`
	Excludes      []string           `yaml:"excludes"`
	OnePassword   onepassword.Config `yaml:"onepassword"`
}

// DefaultConfig returns a configuration with sensible defaults.
func DefaultConfig() Config {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}

	return Config{
		VaultDir:      cwd,
		EncryptedFile: "vault.enc",
		RepoDir:       "",
		Excludes: []string{
			".obsidian/workspace.json",
			".obsidian/workspace-mobile.json",
			".trash",
			".DS_Store",
			"Thumbs.db",
			".git",
		},
		OnePassword: onepassword.DefaultConfig(),
	}
}

// Load reads the config file from the given directory (or walks up to find it).
// If no config file is found, returns defaults.
func Load(startDir string) (Config, error) {
	cfg := DefaultConfig()

	configPath := findConfigFile(startDir)
	if configPath == "" {
		return cfg, nil
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		return cfg, fmt.Errorf("config: failed to read %s: %w", configPath, err)
	}

	cfg, err = parseYAML(data, cfg)
	if err != nil {
		return cfg, fmt.Errorf("config: failed to parse %s: %w", configPath, err)
	}

	// If repo_dir is empty, use the directory containing the config file
	if cfg.RepoDir == "" {
		cfg.RepoDir = filepath.Dir(configPath)
	}

	return cfg, nil
}

// findConfigFile walks up from startDir looking for .obsidian-lock.yaml
func findConfigFile(startDir string) string {
	dir, _ := filepath.Abs(startDir)
	for {
		candidate := filepath.Join(dir, ConfigFileName)
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

// Save writes the config to the specified directory.
func Save(cfg Config, dir string) error {
	path := filepath.Join(dir, ConfigFileName)
	content := marshalYAML(cfg)
	return os.WriteFile(path, []byte(content), 0600)
}

// EncryptedFilePath returns the full path to the encrypted blob.
func (c Config) EncryptedFilePath() string {
	if filepath.IsAbs(c.EncryptedFile) {
		return c.EncryptedFile
	}
	return filepath.Join(c.RepoDir, c.EncryptedFile)
}

// Simple YAML parser — avoids pulling in gopkg.in/yaml.v3 dependency.
// Only handles flat key: value and simple lists.
func parseYAML(data []byte, defaults Config) (Config, error) {
	cfg := defaults
	lines := strings.Split(string(data), "\n")

	var currentKey string
	var listItems []string
	inList := false

	flushList := func() {
		if currentKey == "excludes" && len(listItems) > 0 {
			cfg.Excludes = listItems
		}
		listItems = nil
		inList = false
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// List item
		if strings.HasPrefix(trimmed, "- ") {
			if inList {
				item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
				item = strings.Trim(item, `"'`) // Strip quotes from list items
				listItems = append(listItems, item)
			}
			continue
		}

		// Key: value
		if inList {
			flushList()
		}

		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])

		// Remove quotes
		value = strings.Trim(value, `"'`)

		if value == "" {
			// Could be start of a list or nested block
			currentKey = key
			inList = true
			continue
		}

		switch key {
		case "vault_dir":
			cfg.VaultDir = expandHome(value)
		case "encrypted_file":
			cfg.EncryptedFile = value
		case "repo_dir":
			cfg.RepoDir = expandHome(value)
		case "op_vault":
			cfg.OnePassword.Vault = value
		case "op_item":
			cfg.OnePassword.ItemTitle = value
		case "op_field":
			cfg.OnePassword.FieldName = value
		}
	}

	if inList {
		flushList()
	}

	return cfg, nil
}

func marshalYAML(cfg Config) string {
	var b strings.Builder
	b.WriteString("# obsidian-lock configuration\n")
	b.WriteString("# See: https://github.com/schmidtp0740/obsidian-lock\n\n")
	b.WriteString(fmt.Sprintf("vault_dir: \"%s\"\n", cfg.VaultDir))
	b.WriteString(fmt.Sprintf("encrypted_file: \"%s\"\n", cfg.EncryptedFile))
	if cfg.RepoDir != "" {
		b.WriteString(fmt.Sprintf("repo_dir: \"%s\"\n", cfg.RepoDir))
	}
	b.WriteString("\n# 1Password settings\n")
	b.WriteString(fmt.Sprintf("op_vault: \"%s\"\n", cfg.OnePassword.Vault))
	b.WriteString(fmt.Sprintf("op_item: \"%s\"\n", cfg.OnePassword.ItemTitle))
	b.WriteString(fmt.Sprintf("op_field: \"%s\"\n", cfg.OnePassword.FieldName))
	b.WriteString("\n# Files/directories to exclude from the archive\n")
	b.WriteString("excludes:\n")
	for _, exc := range cfg.Excludes {
		b.WriteString(fmt.Sprintf("  - \"%s\"\n", exc))
	}
	return b.String()
}

func expandHome(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, path[2:])
	}
	return path
}
