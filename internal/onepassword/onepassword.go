// Package onepassword provides integration with the 1Password CLI (op).
// It retrieves and stores encryption keys as Secure Note items.
package onepassword

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
)

// DefaultItemTitle is the 1Password item name for the vault encryption key.
const DefaultItemTitle = "Obsidian Vault Encryption Key"

// Config holds 1Password reference details.
type Config struct {
	Vault     string // 1Password vault name (e.g., "Personal")
	ItemTitle string // Item title in 1Password
	FieldName string // Field name within the item
}

// DefaultConfig returns the default 1Password configuration.
func DefaultConfig() Config {
	return Config{
		Vault:     "Personal",
		ItemTitle: DefaultItemTitle,
		FieldName: "encryption-key",
	}
}

// SecretRef returns the 1Password secret reference URI.
// Format: op://vault/item/field
func (c Config) SecretRef() string {
	return fmt.Sprintf("op://%s/%s/%s", c.Vault, c.ItemTitle, c.FieldName)
}

// ReadKey retrieves the encryption key from 1Password using `op read`.
// Returns the raw key bytes (not hex). The caller must zero the slice after use.
// This will trigger biometric/password auth in 1Password if needed.
func ReadKey(cfg Config) ([]byte, error) {
	opPath, err := exec.LookPath("op")
	if err != nil {
		return nil, fmt.Errorf("1password: `op` CLI not found in PATH. Install from https://developer.1password.com/docs/cli/")
	}

	cmd := exec.Command(opPath, "read", cfg.SecretRef())
	output, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return nil, fmt.Errorf("1password: failed to read key: %s", strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, fmt.Errorf("1password: failed to read key: %w", err)
	}

	// Zero the raw output buffer after we extract the hex bytes
	defer func() {
		for i := range output {
			output[i] = 0
		}
	}()

	// Trim whitespace in-place by slicing (no new string allocation)
	hex := bytes.TrimSpace(output)
	if len(hex) != 64 {
		return nil, fmt.Errorf("1password: key is not 64 hex characters (got %d). Check item '%s' field '%s'",
			len(hex), cfg.ItemTitle, cfg.FieldName)
	}

	key, err := parseHexBytes(hex)
	if err != nil {
		return nil, fmt.Errorf("1password: key is not valid hex: %w", err)
	}

	return key, nil
}

// StoreKey creates a new Secure Note in 1Password with the given hex key.
func StoreKey(cfg Config, hexKey string) error {
	opPath, err := exec.LookPath("op")
	if err != nil {
		return fmt.Errorf("1password: `op` CLI not found in PATH")
	}

	// Pass key via stdin to avoid exposure in process argument list
	cmd := exec.Command(opPath, "item", "create",
		"--category=Secure Note",
		fmt.Sprintf("--title=%s", cfg.ItemTitle),
		fmt.Sprintf("--vault=%s", cfg.Vault),
		fmt.Sprintf("%s[password]=-", cfg.FieldName),
	)
	cmd.Stdin = strings.NewReader(hexKey)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("1password: failed to store key: %s", strings.TrimSpace(string(output)))
	}

	return nil
}

// parseHexBytes decodes a 64-character hex byte slice into 32 raw key bytes.
// Works on []byte directly to avoid creating an immutable string copy of the key.
func parseHexBytes(src []byte) ([]byte, error) {
	dst := make([]byte, hex.DecodedLen(len(src)))
	_, err := hex.Decode(dst, src)
	if err != nil {
		return nil, err
	}
	return dst, nil
}

// CheckCLI verifies the 1Password CLI is installed and authenticated.
func CheckCLI() error {
	opPath, err := exec.LookPath("op")
	if err != nil {
		return fmt.Errorf("1password CLI (`op`) not found. Install: https://developer.1password.com/docs/cli/")
	}

	cmd := exec.Command(opPath, "whoami")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("1password CLI not authenticated. Run `op signin` first.\nOutput: %s",
			strings.TrimSpace(string(output)))
	}

	return nil
}
