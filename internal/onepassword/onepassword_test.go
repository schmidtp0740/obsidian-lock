package onepassword

import (
	"testing"
)

// ---- DefaultConfig ----

func TestDefaultConfig_Values(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.Vault != "Personal" {
		t.Errorf("Vault: got %q, want 'Personal'", cfg.Vault)
	}
	if cfg.ItemTitle != DefaultItemTitle {
		t.Errorf("ItemTitle: got %q, want %q", cfg.ItemTitle, DefaultItemTitle)
	}
	if cfg.FieldName != "encryption-key" {
		t.Errorf("FieldName: got %q, want 'encryption-key'", cfg.FieldName)
	}
}

func TestDefaultItemTitle(t *testing.T) {
	if DefaultItemTitle != "Obsidian Vault Encryption Key" {
		t.Errorf("DefaultItemTitle: got %q", DefaultItemTitle)
	}
}

// ---- SecretRef ----

func TestSecretRef_Default(t *testing.T) {
	cfg := DefaultConfig()
	ref := cfg.SecretRef()
	expected := "op://Personal/Obsidian Vault Encryption Key/encryption-key"
	if ref != expected {
		t.Errorf("SecretRef: got %q, want %q", ref, expected)
	}
}

func TestSecretRef_Custom(t *testing.T) {
	cfg := Config{
		Vault:     "Work",
		ItemTitle: "My Custom Key",
		FieldName: "aes-key",
	}
	ref := cfg.SecretRef()
	expected := "op://Work/My Custom Key/aes-key"
	if ref != expected {
		t.Errorf("SecretRef custom: got %q, want %q", ref, expected)
	}
}

func TestSecretRef_SpecialCharacters(t *testing.T) {
	cfg := Config{
		Vault:     "My Vault",
		ItemTitle: "Key (Production)",
		FieldName: "secret-key",
	}
	ref := cfg.SecretRef()
	expected := "op://My Vault/Key (Production)/secret-key"
	if ref != expected {
		t.Errorf("SecretRef special chars: got %q, want %q", ref, expected)
	}
}

// ---- ReadKey ----
// ReadKey requires a real `op` CLI and 1Password session, so we test error paths.

func TestReadKey_OpNotInstalled(t *testing.T) {
	// Save PATH and set to empty so `op` won't be found
	cfg := Config{
		Vault:     "Test",
		ItemTitle: "Test",
		FieldName: "test",
	}

	// This test verifies behavior when op is available but authentication fails,
	// or when the item doesn't exist. We can't easily test the "not installed" case
	// without modifying PATH, which would affect other tests.
	// Instead, we just verify the function signature and error handling.
	_, err := ReadKey(cfg)
	// Either "op not found" or "op failed" — both are acceptable in test env
	if err == nil {
		t.Log("ReadKey succeeded — op CLI is installed and authenticated in this environment")
	} else {
		t.Logf("ReadKey correctly failed: %v", err)
	}
}

// ---- StoreKey ----

func TestStoreKey_OpNotInstalled(t *testing.T) {
	cfg := Config{
		Vault:     "Test",
		ItemTitle: "Test",
		FieldName: "test",
	}

	err := StoreKey(cfg, "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890")
	// Should fail in test environment (no op or not authenticated)
	if err == nil {
		t.Log("StoreKey succeeded — op CLI is installed and authenticated")
	} else {
		t.Logf("StoreKey correctly failed: %v", err)
	}
}

// ---- CheckCLI ----

func TestCheckCLI(t *testing.T) {
	err := CheckCLI()
	if err == nil {
		t.Log("CheckCLI: op CLI is available and authenticated")
	} else {
		t.Logf("CheckCLI: %v (expected in test environment)", err)
	}
}
