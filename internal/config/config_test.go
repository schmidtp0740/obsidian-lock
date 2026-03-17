package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/schmidtp0740/obsidian-lock/internal/onepassword"
)

// ---- DefaultConfig ----

func TestDefaultConfig_EncryptedFile(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.EncryptedFile != "vault.enc" {
		t.Errorf("expected vault.enc, got %s", cfg.EncryptedFile)
	}
}

func TestDefaultConfig_HasExcludes(t *testing.T) {
	cfg := DefaultConfig()
	if len(cfg.Excludes) == 0 {
		t.Error("expected default excludes to be non-empty")
	}
}

func TestDefaultConfig_OnePasswordDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.OnePassword.Vault != "Personal" {
		t.Errorf("expected 1P vault 'Personal', got %s", cfg.OnePassword.Vault)
	}
	if cfg.OnePassword.ItemTitle != onepassword.DefaultItemTitle {
		t.Errorf("expected 1P item title '%s', got %s", onepassword.DefaultItemTitle, cfg.OnePassword.ItemTitle)
	}
	if cfg.OnePassword.FieldName != "encryption-key" {
		t.Errorf("expected 1P field 'encryption-key', got %s", cfg.OnePassword.FieldName)
	}
}

// ---- parseYAML ----

func TestParseYAML_BasicValues(t *testing.T) {
	yaml := `
vault_dir: "/home/user/vault"
encrypted_file: "my-vault.enc"
repo_dir: "/home/user/repo"
op_vault: "Work"
op_item: "My Key"
op_field: "key-field"
`
	cfg, err := parseYAML([]byte(yaml), DefaultConfig())
	if err != nil {
		t.Fatalf("parseYAML: %v", err)
	}

	if cfg.VaultDir != "/home/user/vault" {
		t.Errorf("vault_dir: got %s", cfg.VaultDir)
	}
	if cfg.EncryptedFile != "my-vault.enc" {
		t.Errorf("encrypted_file: got %s", cfg.EncryptedFile)
	}
	if cfg.RepoDir != "/home/user/repo" {
		t.Errorf("repo_dir: got %s", cfg.RepoDir)
	}
	if cfg.OnePassword.Vault != "Work" {
		t.Errorf("op_vault: got %s", cfg.OnePassword.Vault)
	}
	if cfg.OnePassword.ItemTitle != "My Key" {
		t.Errorf("op_item: got %s", cfg.OnePassword.ItemTitle)
	}
	if cfg.OnePassword.FieldName != "key-field" {
		t.Errorf("op_field: got %s", cfg.OnePassword.FieldName)
	}
}

func TestParseYAML_QuotedValues(t *testing.T) {
	yaml := `vault_dir: "/path/with spaces/vault"`
	cfg, _ := parseYAML([]byte(yaml), DefaultConfig())
	if cfg.VaultDir != "/path/with spaces/vault" {
		t.Errorf("quoted value: got %q", cfg.VaultDir)
	}
}

func TestParseYAML_SingleQuotedValues(t *testing.T) {
	yaml := `vault_dir: '/path/to/vault'`
	cfg, _ := parseYAML([]byte(yaml), DefaultConfig())
	if cfg.VaultDir != "/path/to/vault" {
		t.Errorf("single quoted value: got %q", cfg.VaultDir)
	}
}

func TestParseYAML_Comments(t *testing.T) {
	yaml := `
# This is a comment
vault_dir: "/my/vault"
# Another comment
encrypted_file: "test.enc"
`
	cfg, _ := parseYAML([]byte(yaml), DefaultConfig())
	if cfg.VaultDir != "/my/vault" {
		t.Errorf("comment handling: vault_dir = %q", cfg.VaultDir)
	}
	if cfg.EncryptedFile != "test.enc" {
		t.Errorf("comment handling: encrypted_file = %q", cfg.EncryptedFile)
	}
}

func TestParseYAML_EmptyLines(t *testing.T) {
	yaml := `
vault_dir: "/my/vault"

encrypted_file: "test.enc"

`
	cfg, _ := parseYAML([]byte(yaml), DefaultConfig())
	if cfg.VaultDir != "/my/vault" {
		t.Errorf("empty lines: vault_dir = %q", cfg.VaultDir)
	}
}

func TestParseYAML_ExcludesList(t *testing.T) {
	yaml := `
excludes:
  - ".trash"
  - ".DS_Store"
  - "node_modules"
`
	cfg, _ := parseYAML([]byte(yaml), DefaultConfig())
	if len(cfg.Excludes) != 3 {
		t.Fatalf("expected 3 excludes, got %d: %v", len(cfg.Excludes), cfg.Excludes)
	}
	expected := []string{".trash", ".DS_Store", "node_modules"}
	for i, e := range expected {
		if cfg.Excludes[i] != e {
			t.Errorf("excludes[%d]: got %q, want %q", i, cfg.Excludes[i], e)
		}
	}
}

func TestParseYAML_ExcludesListWithQuotes(t *testing.T) {
	yaml := `
excludes:
  - ".obsidian/workspace.json"
  - ".git"
`
	cfg, _ := parseYAML([]byte(yaml), DefaultConfig())
	if len(cfg.Excludes) != 2 {
		t.Fatalf("expected 2 excludes, got %d", len(cfg.Excludes))
	}
}

func TestParseYAML_DefaultsPreserved(t *testing.T) {
	// Only override vault_dir, everything else should stay default
	yaml := `vault_dir: "/custom/path"`
	defaults := DefaultConfig()
	cfg, _ := parseYAML([]byte(yaml), defaults)

	if cfg.VaultDir != "/custom/path" {
		t.Errorf("vault_dir should be overridden")
	}
	if cfg.EncryptedFile != defaults.EncryptedFile {
		t.Errorf("encrypted_file should stay default")
	}
	if cfg.OnePassword.Vault != defaults.OnePassword.Vault {
		t.Errorf("op_vault should stay default")
	}
}

func TestParseYAML_EmptyInput(t *testing.T) {
	defaults := DefaultConfig()
	cfg, err := parseYAML([]byte(""), defaults)
	if err != nil {
		t.Fatalf("parseYAML empty: %v", err)
	}
	if cfg.EncryptedFile != defaults.EncryptedFile {
		t.Error("empty input should return defaults")
	}
}

func TestParseYAML_HomeTildeExpansion(t *testing.T) {
	yaml := `vault_dir: "~/my-vault"`
	cfg, _ := parseYAML([]byte(yaml), DefaultConfig())

	home, _ := os.UserHomeDir()
	expected := filepath.Join(home, "my-vault")
	if cfg.VaultDir != expected {
		t.Errorf("tilde expansion: got %q, want %q", cfg.VaultDir, expected)
	}
}

func TestParseYAML_ListFollowedByKeyValue(t *testing.T) {
	yaml := `
excludes:
  - ".trash"
  - ".git"
vault_dir: "/after/list"
`
	cfg, _ := parseYAML([]byte(yaml), DefaultConfig())
	if len(cfg.Excludes) != 2 {
		t.Errorf("excludes: got %d items", len(cfg.Excludes))
	}
	if cfg.VaultDir != "/after/list" {
		t.Errorf("vault_dir after list: got %q", cfg.VaultDir)
	}
}

// ---- marshalYAML ----

func TestMarshalYAML_ContainsAllFields(t *testing.T) {
	cfg := Config{
		VaultDir:      "/test/vault",
		EncryptedFile: "test.enc",
		RepoDir:       "/test/repo",
		Excludes:      []string{".trash", ".DS_Store"},
		OnePassword: onepassword.Config{
			Vault:     "TestVault",
			ItemTitle: "TestItem",
			FieldName: "test-field",
		},
	}

	output := marshalYAML(cfg)

	checks := map[string]string{
		"vault_dir":      "/test/vault",
		"encrypted_file": "test.enc",
		"repo_dir":       "/test/repo",
		"op_vault":       "TestVault",
		"op_item":        "TestItem",
		"op_field":       "test-field",
	}

	for key, value := range checks {
		if !strings.Contains(output, key) {
			t.Errorf("missing key: %s", key)
		}
		if !strings.Contains(output, value) {
			t.Errorf("missing value for %s: %s", key, value)
		}
	}

	if !strings.Contains(output, "- \".trash\"") {
		t.Error("missing exclude: .trash")
	}
	if !strings.Contains(output, "- \".DS_Store\"") {
		t.Error("missing exclude: .DS_Store")
	}
}

func TestMarshalYAML_OmitsEmptyRepoDir(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RepoDir = ""
	output := marshalYAML(cfg)

	if strings.Contains(output, "repo_dir:") {
		t.Error("repo_dir should be omitted when empty")
	}
}

func TestMarshalParseYAML_Roundtrip(t *testing.T) {
	original := Config{
		VaultDir:      "/roundtrip/vault",
		EncryptedFile: "roundtrip.enc",
		RepoDir:       "/roundtrip/repo",
		Excludes:      []string{".trash", ".git", ".DS_Store"},
		OnePassword: onepassword.Config{
			Vault:     "RoundtripVault",
			ItemTitle: "RoundtripKey",
			FieldName: "rt-field",
		},
	}

	yamlStr := marshalYAML(original)
	parsed, err := parseYAML([]byte(yamlStr), DefaultConfig())
	if err != nil {
		t.Fatalf("roundtrip parse: %v", err)
	}

	if parsed.VaultDir != original.VaultDir {
		t.Errorf("vault_dir: got %q, want %q", parsed.VaultDir, original.VaultDir)
	}
	if parsed.EncryptedFile != original.EncryptedFile {
		t.Errorf("encrypted_file: got %q, want %q", parsed.EncryptedFile, original.EncryptedFile)
	}
	if parsed.RepoDir != original.RepoDir {
		t.Errorf("repo_dir: got %q, want %q", parsed.RepoDir, original.RepoDir)
	}
	if len(parsed.Excludes) != len(original.Excludes) {
		t.Errorf("excludes count: got %d, want %d", len(parsed.Excludes), len(original.Excludes))
	}
	if parsed.OnePassword.Vault != original.OnePassword.Vault {
		t.Errorf("op_vault: got %q, want %q", parsed.OnePassword.Vault, original.OnePassword.Vault)
	}
}

// ---- Save / Load ----

func TestSaveLoad_Roundtrip(t *testing.T) {
	dir := t.TempDir()
	original := Config{
		VaultDir:      "/save/vault",
		EncryptedFile: "saved.enc",
		RepoDir:       dir,
		Excludes:      []string{".trash"},
		OnePassword: onepassword.Config{
			Vault:     "SaveVault",
			ItemTitle: "SaveKey",
			FieldName: "save-field",
		},
	}

	if err := Save(original, dir); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Verify file exists
	configPath := filepath.Join(dir, ConfigFileName)
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		t.Fatal("config file not created")
	}

	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if loaded.VaultDir != original.VaultDir {
		t.Errorf("loaded vault_dir: got %q, want %q", loaded.VaultDir, original.VaultDir)
	}
	if loaded.EncryptedFile != original.EncryptedFile {
		t.Errorf("loaded encrypted_file: got %q, want %q", loaded.EncryptedFile, original.EncryptedFile)
	}
}

func TestLoad_NoConfigFile(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load with no config: %v", err)
	}
	// Should return defaults
	if cfg.EncryptedFile != "vault.enc" {
		t.Errorf("expected default encrypted_file, got %s", cfg.EncryptedFile)
	}
}

func TestLoad_WalksUpDirectories(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "a", "b", "c")
	os.MkdirAll(sub, 0755)

	cfg := DefaultConfig()
	cfg.VaultDir = "/walked-up"
	Save(cfg, root)

	loaded, err := Load(sub)
	if err != nil {
		t.Fatalf("Load walk-up: %v", err)
	}
	if loaded.VaultDir != "/walked-up" {
		t.Errorf("walk-up: got %q, want /walked-up", loaded.VaultDir)
	}
}

// ---- EncryptedFilePath ----

func TestEncryptedFilePath_Relative(t *testing.T) {
	cfg := Config{
		EncryptedFile: "vault.enc",
		RepoDir:       "/my/repo",
	}
	got := cfg.EncryptedFilePath()
	if got != "/my/repo/vault.enc" {
		t.Errorf("relative: got %q", got)
	}
}

func TestEncryptedFilePath_Absolute(t *testing.T) {
	cfg := Config{
		EncryptedFile: "/absolute/path/vault.enc",
		RepoDir:       "/my/repo",
	}
	got := cfg.EncryptedFilePath()
	if got != "/absolute/path/vault.enc" {
		t.Errorf("absolute: got %q", got)
	}
}

func TestEncryptedFilePath_EmptyRepo(t *testing.T) {
	cfg := Config{
		EncryptedFile: "vault.enc",
		RepoDir:       "",
	}
	got := cfg.EncryptedFilePath()
	if got != "vault.enc" {
		t.Errorf("empty repo: got %q", got)
	}
}

// ---- expandHome ----

func TestExpandHome_WithTilde(t *testing.T) {
	home, _ := os.UserHomeDir()
	got := expandHome("~/Documents")
	expected := filepath.Join(home, "Documents")
	if got != expected {
		t.Errorf("expandHome: got %q, want %q", got, expected)
	}
}

func TestExpandHome_WithoutTilde(t *testing.T) {
	got := expandHome("/absolute/path")
	if got != "/absolute/path" {
		t.Errorf("expandHome no tilde: got %q", got)
	}
}

func TestExpandHome_JustTildeSlash(t *testing.T) {
	home, _ := os.UserHomeDir()
	got := expandHome("~/")
	if got != home {
		t.Errorf("expandHome ~/: got %q, want %q", got, home)
	}
}

func TestExpandHome_TildeWithoutSlash(t *testing.T) {
	// "~something" should NOT be expanded
	got := expandHome("~something")
	if got != "~something" {
		t.Errorf("expandHome ~something: got %q", got)
	}
}

// ---- findConfigFile ----

func TestFindConfigFile_InCurrentDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ConfigFileName), []byte("test"), 0644)

	got := findConfigFile(dir)
	if got == "" {
		t.Error("findConfigFile: should find config in current dir")
	}
}

func TestFindConfigFile_InParentDir(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, ConfigFileName), []byte("test"), 0644)

	child := filepath.Join(root, "sub", "dir")
	os.MkdirAll(child, 0755)

	got := findConfigFile(child)
	if got == "" {
		t.Error("findConfigFile: should find config in parent dir")
	}
	if filepath.Dir(got) != root {
		t.Errorf("findConfigFile: found in %q, expected %q", filepath.Dir(got), root)
	}
}

func TestFindConfigFile_NotFound(t *testing.T) {
	dir := t.TempDir()
	got := findConfigFile(dir)
	if got != "" {
		t.Errorf("findConfigFile: should return empty, got %q", got)
	}
}

// ---- ConfigFileName ----

func TestConfigFileName(t *testing.T) {
	if ConfigFileName != ".obsidian-lock.yaml" {
		t.Errorf("ConfigFileName: got %q", ConfigFileName)
	}
}
