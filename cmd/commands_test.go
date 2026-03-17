package cmd

import (
	"testing"
	"time"

	"github.com/schmidtp0740/obsidian-lock/internal/config"
)

// ---- humanSize ----

func TestHumanSize_Bytes(t *testing.T) {
	tests := []struct {
		input    int
		expected string
	}{
		{0, "0 B"},
		{1, "1 B"},
		{512, "512 B"},
		{1023, "1023 B"},
	}
	for _, tt := range tests {
		got := humanSize(tt.input)
		if got != tt.expected {
			t.Errorf("humanSize(%d) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestHumanSize_KB(t *testing.T) {
	tests := []struct {
		input    int
		expected string
	}{
		{1024, "1.0 KB"},
		{1536, "1.5 KB"},
		{10240, "10.0 KB"},
		{1048575, "1024.0 KB"}, // just under 1MB
	}
	for _, tt := range tests {
		got := humanSize(tt.input)
		if got != tt.expected {
			t.Errorf("humanSize(%d) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestHumanSize_MB(t *testing.T) {
	tests := []struct {
		input    int
		expected string
	}{
		{1048576, "1.0 MB"},
		{5242880, "5.0 MB"},
		{104857600, "100.0 MB"},
	}
	for _, tt := range tests {
		got := humanSize(tt.input)
		if got != tt.expected {
			t.Errorf("humanSize(%d) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestHumanSize_GB(t *testing.T) {
	tests := []struct {
		input    int
		expected string
	}{
		{1073741824, "1.0 GB"},
		{2147483648, "2.0 GB"},
	}
	for _, tt := range tests {
		got := humanSize(tt.input)
		if got != tt.expected {
			t.Errorf("humanSize(%d) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

// ---- ParseFlags ----

func TestParseFlags_VaultDir(t *testing.T) {
	cfg := config.DefaultConfig()
	_, _ = ParseFlags([]string{"--vault-dir", "/custom/vault"}, &cfg)

	if cfg.VaultDir != "/custom/vault" {
		t.Errorf("--vault-dir: got %q", cfg.VaultDir)
	}
}

func TestParseFlags_RepoDir(t *testing.T) {
	cfg := config.DefaultConfig()
	_, _ = ParseFlags([]string{"--repo-dir", "/custom/repo"}, &cfg)

	if cfg.RepoDir != "/custom/repo" {
		t.Errorf("--repo-dir: got %q", cfg.RepoDir)
	}
}

func TestParseFlags_Debounce(t *testing.T) {
	cfg := config.DefaultConfig()
	_, debounce := ParseFlags([]string{"--debounce", "60s"}, &cfg)

	if debounce != 60*time.Second {
		t.Errorf("--debounce: got %v, want 60s", debounce)
	}
}

func TestParseFlags_DebounceDuration(t *testing.T) {
	cfg := config.DefaultConfig()
	_, debounce := ParseFlags([]string{"--debounce", "2m30s"}, &cfg)

	if debounce != 2*time.Minute+30*time.Second {
		t.Errorf("--debounce 2m30s: got %v", debounce)
	}
}

func TestParseFlags_DefaultDebounce(t *testing.T) {
	cfg := config.DefaultConfig()
	_, debounce := ParseFlags([]string{}, &cfg)

	if debounce != 30*time.Second {
		t.Errorf("default debounce: got %v, want 30s", debounce)
	}
}

func TestParseFlags_InvalidDebounce(t *testing.T) {
	cfg := config.DefaultConfig()
	_, debounce := ParseFlags([]string{"--debounce", "not-a-duration"}, &cfg)

	// Should fall back to default
	if debounce != 30*time.Second {
		t.Errorf("invalid debounce should default to 30s, got %v", debounce)
	}
}

func TestParseFlags_AllFlags(t *testing.T) {
	cfg := config.DefaultConfig()
	remaining, debounce := ParseFlags([]string{
		"--vault-dir", "/my/vault",
		"--repo-dir", "/my/repo",
		"--debounce", "45s",
	}, &cfg)

	if cfg.VaultDir != "/my/vault" {
		t.Errorf("vault-dir: %q", cfg.VaultDir)
	}
	if cfg.RepoDir != "/my/repo" {
		t.Errorf("repo-dir: %q", cfg.RepoDir)
	}
	if debounce != 45*time.Second {
		t.Errorf("debounce: %v", debounce)
	}
	if len(remaining) != 0 {
		t.Errorf("remaining: %v", remaining)
	}
}

func TestParseFlags_PositionalArgs(t *testing.T) {
	cfg := config.DefaultConfig()
	remaining, _ := ParseFlags([]string{"encrypt", "--vault-dir", "/vault", "extra"}, &cfg)

	if len(remaining) != 2 {
		t.Fatalf("expected 2 remaining args, got %d: %v", len(remaining), remaining)
	}
	if remaining[0] != "encrypt" {
		t.Errorf("remaining[0]: got %q", remaining[0])
	}
	if remaining[1] != "extra" {
		t.Errorf("remaining[1]: got %q", remaining[1])
	}
}

func TestParseFlags_EmptyArgs(t *testing.T) {
	cfg := config.DefaultConfig()
	remaining, debounce := ParseFlags(nil, &cfg)

	if len(remaining) != 0 {
		t.Errorf("expected 0 remaining, got %d", len(remaining))
	}
	if debounce != 30*time.Second {
		t.Errorf("debounce: %v", debounce)
	}
}

func TestParseFlags_UnknownFlagsIgnored(t *testing.T) {
	cfg := config.DefaultConfig()
	remaining, _ := ParseFlags([]string{"--unknown-flag", "value"}, &cfg)

	// Unknown flags starting with -- are dropped, their values become positional
	if len(remaining) != 1 {
		t.Errorf("expected 1 remaining (the value), got %d: %v", len(remaining), remaining)
	}
}

func TestParseFlags_FlagAtEnd(t *testing.T) {
	cfg := config.DefaultConfig()
	// --vault-dir without a value at end of args
	_, _ = ParseFlags([]string{"--vault-dir"}, &cfg)
	// Should not panic, vault-dir stays at default
}

func TestParseFlags_MixedOrder(t *testing.T) {
	cfg := config.DefaultConfig()
	remaining, debounce := ParseFlags([]string{
		"positional1",
		"--debounce", "10s",
		"positional2",
		"--vault-dir", "/v",
	}, &cfg)

	if cfg.VaultDir != "/v" {
		t.Errorf("vault-dir: %q", cfg.VaultDir)
	}
	if debounce != 10*time.Second {
		t.Errorf("debounce: %v", debounce)
	}
	if len(remaining) != 2 {
		t.Errorf("remaining: %v", remaining)
	}
}

// ---- PrintUsage ----

func TestPrintUsage_NoPanic(t *testing.T) {
	// Just verify it doesn't panic
	PrintUsage()
}
