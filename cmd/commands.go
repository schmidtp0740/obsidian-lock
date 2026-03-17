// Package cmd implements all obsidian-lock CLI commands.
package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/schmidtp0740/obsidian-lock/internal/archive"
	"github.com/schmidtp0740/obsidian-lock/internal/config"
	lockcrypto "github.com/schmidtp0740/obsidian-lock/internal/crypto"
	"github.com/schmidtp0740/obsidian-lock/internal/onepassword"
	"github.com/schmidtp0740/obsidian-lock/internal/watcher"
)

// Setup generates a new encryption key and stores it in 1Password.
// Also creates the config file in the current directory.
func Setup(cfg config.Config) error {
	fmt.Println("=== obsidian-lock setup ===")
	fmt.Println()

	// Check 1Password CLI
	fmt.Print("Checking 1Password CLI... ")
	if err := onepassword.CheckCLI(); err != nil {
		return err
	}
	fmt.Println("OK")

	// Generate key
	fmt.Print("Generating 256-bit AES key... ")
	hexKey, err := lockcrypto.GenerateKey()
	if err != nil {
		return err
	}
	fmt.Println("OK")

	// Store in 1Password
	fmt.Printf("Storing key in 1Password (vault: %s, item: %s)... ", cfg.OnePassword.Vault, cfg.OnePassword.ItemTitle)
	if err := onepassword.StoreKey(cfg.OnePassword, hexKey); err != nil {
		return err
	}
	fmt.Println("OK")

	// Write config file
	cwd, _ := os.Getwd()
	fmt.Printf("Writing config to %s... ", filepath.Join(cwd, config.ConfigFileName))
	if err := config.Save(cfg, cwd); err != nil {
		return err
	}
	fmt.Println("OK")

	fmt.Println()
	fmt.Println("Setup complete!")
	fmt.Println()
	fmt.Printf("  Vault directory:  %s\n", cfg.VaultDir)
	fmt.Printf("  Encrypted file:   %s\n", cfg.EncryptedFile)
	fmt.Printf("  1Password item:   %s\n", cfg.OnePassword.ItemTitle)
	fmt.Println()
	fmt.Println("IMPORTANT: The encryption key in 1Password is the ONLY way to decrypt your vault.")
	fmt.Println("           Do NOT delete the 1Password item.")
	fmt.Println()
	fmt.Println("Next steps:")
	fmt.Println("  obsidian-lock encrypt    # Encrypt your vault")
	fmt.Println("  obsidian-lock decrypt    # Decrypt your vault")
	fmt.Println("  obsidian-lock sync       # Encrypt + git commit + push")

	return nil
}

// Encrypt compresses and encrypts the vault to a single blob.
func Encrypt(cfg config.Config) error {
	key, err := getKey(cfg)
	if err != nil {
		return err
	}
	defer lockcrypto.ZeroKey(key)

	// Verify vault directory exists
	if _, err := os.Stat(cfg.VaultDir); os.IsNotExist(err) {
		return fmt.Errorf("vault directory not found: %s", cfg.VaultDir)
	}

	// Create tar archive
	fmt.Printf("Archiving vault: %s\n", cfg.VaultDir)
	tarData, err := archive.CreateTar(cfg.VaultDir, cfg.Excludes)
	if err != nil {
		return err
	}
	fmt.Printf("  Archive size: %s\n", humanSize(len(tarData)))

	// Compress
	fmt.Print("Compressing... ")
	compressed, flags, err := archive.Compress(tarData)
	if err != nil {
		return err
	}

	method := "gzip"
	if flags&lockcrypto.FlagZstd != 0 {
		method = "zstd"
	}
	ratio := float64(len(compressed)) / float64(len(tarData)) * 100
	fmt.Printf("%s → %s (%.0f%% of original, method: %s)\n", humanSize(len(tarData)), humanSize(len(compressed)), ratio, method)

	// Encrypt
	fmt.Print("Encrypting with AES-256-GCM... ")
	outPath := cfg.EncryptedFilePath()
	if err := lockcrypto.Encrypt(key, compressed, flags, outPath); err != nil {
		return err
	}

	fmt.Printf("done\n")
	if info, err := os.Stat(outPath); err == nil {
		fmt.Printf("\n  Output: %s (%s)\n", outPath, humanSize(int(info.Size())))
	} else {
		fmt.Printf("\n  Output: %s (size unknown: %v)\n", outPath, err)
	}

	return nil
}

// Decrypt decrypts the encrypted blob and extracts the vault.
func Decrypt(cfg config.Config) error {
	key, err := getKey(cfg)
	if err != nil {
		return err
	}
	defer lockcrypto.ZeroKey(key)

	encPath := cfg.EncryptedFilePath()

	// Verify encrypted file exists
	if _, err := os.Stat(encPath); os.IsNotExist(err) {
		return fmt.Errorf("encrypted file not found: %s", encPath)
	}

	// Decrypt
	fmt.Printf("Decrypting: %s\n", encPath)
	compressed, flags, err := lockcrypto.Decrypt(key, encPath)
	if err != nil {
		return err
	}
	fmt.Println("  Authentication tag verified ✓")

	// Decompress
	fmt.Print("Decompressing... ")
	tarData, err := archive.Decompress(compressed, flags)
	if err != nil {
		return err
	}
	fmt.Printf("%s → %s\n", humanSize(len(compressed)), humanSize(len(tarData)))

	// Extract
	parentDir := filepath.Dir(cfg.VaultDir)
	fmt.Printf("Extracting to: %s\n", cfg.VaultDir)
	if err := archive.ExtractTar(tarData, parentDir); err != nil {
		return err
	}

	fmt.Println("\nVault decrypted successfully.")

	return nil
}

// Verify checks the encrypted file's integrity without decrypting.
func Verify(cfg config.Config) error {
	key, err := getKey(cfg)
	if err != nil {
		return err
	}
	defer lockcrypto.ZeroKey(key)

	encPath := cfg.EncryptedFilePath()

	info, err := os.Stat(encPath)
	if os.IsNotExist(err) {
		return fmt.Errorf("encrypted file not found: %s", encPath)
	}

	fmt.Printf("Verifying: %s (%s)\n", encPath, humanSize(int(info.Size())))

	flags, plaintextSize, err := lockcrypto.Verify(key, encPath)
	if err != nil {
		fmt.Println("\n  FAILED: Authentication tag mismatch!")
		fmt.Println("  The file may have been tampered with or the key is wrong.")
		return err
	}

	method := "none"
	if flags&lockcrypto.FlagZstd != 0 {
		method = "zstd"
	} else if flags&lockcrypto.FlagGzip != 0 {
		method = "gzip"
	}

	fmt.Println("\n  Status:          VERIFIED ✓")
	fmt.Printf("  Encrypted size:  %s\n", humanSize(int(info.Size())))
	fmt.Printf("  Compressed size: %s\n", humanSize(plaintextSize))
	fmt.Printf("  Compression:     %s\n", method)
	fmt.Printf("  File format:     v%d\n", lockcrypto.Version)

	return nil
}

// Diff decrypts to a temp directory and shows what changed since last encryption.
func Diff(cfg config.Config) error {
	key, err := getKey(cfg)
	if err != nil {
		return err
	}
	defer lockcrypto.ZeroKey(key)

	encPath := cfg.EncryptedFilePath()
	if _, err := os.Stat(encPath); os.IsNotExist(err) {
		return fmt.Errorf("encrypted file not found: %s\n(Run 'encrypt' first to create a baseline)", encPath)
	}

	// Decrypt to a temp directory
	tmpDir, err := os.MkdirTemp("", "obsidian-lock-diff-*")
	if err != nil {
		return fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	fmt.Println("Decrypting last encrypted version to temp directory...")
	compressed, flags, err := lockcrypto.Decrypt(key, encPath)
	if err != nil {
		return err
	}

	tarData, err := archive.Decompress(compressed, flags)
	if err != nil {
		return err
	}

	if err := archive.ExtractTar(tarData, tmpDir); err != nil {
		return err
	}

	// The extracted vault is at tmpDir/<vault-basename>/
	vaultBasename := filepath.Base(cfg.VaultDir)
	oldVault := filepath.Join(tmpDir, vaultBasename)

	// Use diff command
	fmt.Printf("\nComparing:\n  Current:   %s\n  Encrypted: %s (from %s)\n\n", cfg.VaultDir, oldVault, encPath)

	diffCmd := exec.Command("diff", "-rq",
		"--exclude=.obsidian",
		"--exclude=.DS_Store",
		"--exclude=.git",
		"--exclude=.trash",
		oldVault, cfg.VaultDir,
	)
	diffCmd.Stdout = os.Stdout
	diffCmd.Stderr = os.Stderr
	err = diffCmd.Run()

	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			// diff returns exit code 1 when differences found — that's expected
			fmt.Println("\n(Differences found between current vault and last encrypted version)")
			return nil
		}
		return fmt.Errorf("diff command failed: %w", err)
	}

	fmt.Println("No differences — vault matches the encrypted version.")
	return nil
}

// Sync encrypts the vault and commits + pushes to git.
func Sync(cfg config.Config) error {
	repoDir := cfg.RepoDir
	if repoDir == "" {
		return fmt.Errorf("repo_dir not set in config. Run 'obsidian-lock setup' first")
	}

	// Check if we're in a git repo
	gitCmd := exec.Command("git", "-C", repoDir, "status", "--porcelain")
	if err := gitCmd.Run(); err != nil {
		return fmt.Errorf("not a git repository: %s", repoDir)
	}

	// Pull latest
	fmt.Println("Pulling latest from remote...")
	pullCmd := exec.Command("git", "-C", repoDir, "pull", "--rebase", "origin", "main")
	pullCmd.Stdout = os.Stdout
	pullCmd.Stderr = os.Stderr
	pullCmd.Run() // OK if this fails (e.g., no remote yet)

	// Encrypt
	if err := Encrypt(cfg); err != nil {
		return err
	}

	// Git add + commit + push
	timestamp := time.Now().Format("2006-01-02 15:04")

	addCmd := exec.Command("git", "-C", repoDir, "add", cfg.EncryptedFile)
	if err := addCmd.Run(); err != nil {
		return fmt.Errorf("git add failed: %w", err)
	}

	commitCmd := exec.Command("git", "-C", repoDir, "commit", "-m", fmt.Sprintf("vault: sync %s", timestamp))
	commitCmd.Stdout = os.Stdout
	commitCmd.Stderr = os.Stderr
	if err := commitCmd.Run(); err != nil {
		fmt.Println("No changes to commit.")
		return nil
	}

	fmt.Println("Pushing to remote...")
	pushCmd := exec.Command("git", "-C", repoDir, "push", "origin", "main")
	pushCmd.Stdout = os.Stdout
	pushCmd.Stderr = os.Stderr
	if err := pushCmd.Run(); err != nil {
		return fmt.Errorf("git push failed: %w", err)
	}

	fmt.Printf("\nSync complete at %s\n", timestamp)
	return nil
}

// Watch starts the auto-sync daemon using fsnotify.
func Watch(cfg config.Config, debounce time.Duration) error {
	if _, err := os.Stat(cfg.VaultDir); os.IsNotExist(err) {
		return fmt.Errorf("vault directory not found: %s", cfg.VaultDir)
	}

	handler := func() error {
		return Encrypt(cfg)
	}

	w := watcher.New(cfg.VaultDir, cfg.Excludes, debounce, handler)

	fmt.Printf("Watching vault: %s\n", cfg.VaultDir)
	fmt.Printf("Debounce:       %s\n", debounce)
	fmt.Printf("Output:         %s\n", cfg.EncryptedFilePath())
	fmt.Println()
	fmt.Println("Press Ctrl+C to stop.")
	fmt.Println()

	if err := w.Start(); err != nil {
		return err
	}

	// Wait for interrupt signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	fmt.Println("\nStopping watcher...")
	w.Stop()
	fmt.Println("Done.")

	return nil
}

// --- helpers ---

func getKey(cfg config.Config) ([]byte, error) {
	fmt.Print("Retrieving key from 1Password... ")
	key, err := onepassword.ReadKey(cfg.OnePassword)
	if err != nil {
		fmt.Println("FAILED")
		return nil, err
	}
	fmt.Println("OK")

	if len(key) != lockcrypto.KeySize {
		return nil, fmt.Errorf("1password: key must be exactly %d bytes, got %d", lockcrypto.KeySize, len(key))
	}

	return key, nil
}

func humanSize(bytes int) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)
	switch {
	case bytes >= GB:
		return fmt.Sprintf("%.1f GB", float64(bytes)/float64(GB))
	case bytes >= MB:
		return fmt.Sprintf("%.1f MB", float64(bytes)/float64(MB))
	case bytes >= KB:
		return fmt.Sprintf("%.1f KB", float64(bytes)/float64(KB))
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}

// PrintUsage outputs the CLI help text.
func PrintUsage() {
	usage := `obsidian-lock — Encrypt your Obsidian vault for GitHub storage

USAGE:
  obsidian-lock <command> [options]

COMMANDS:
  setup       Generate encryption key, store in 1Password, create config
  encrypt     Compress and encrypt the vault to a single blob
  decrypt     Decrypt the blob and extract the vault
  verify      Check encrypted file integrity without decrypting
  diff        Show changes between current vault and last encrypted version
  sync        Encrypt + git commit + git push
  watch       Auto-encrypt on vault changes (daemon mode)
  version     Print version information

OPTIONS:
  --vault-dir <path>    Override vault directory from config
  --repo-dir <path>     Override repo directory from config
  --debounce <duration> Debounce duration for watch mode (default: 30s)

CONFIG:
  Reads .obsidian-lock.yaml from current directory or parent directories.
  Run 'obsidian-lock setup' to create the config file.

EXAMPLES:
  obsidian-lock setup
  obsidian-lock encrypt
  obsidian-lock decrypt
  obsidian-lock verify
  obsidian-lock diff
  obsidian-lock sync
  obsidian-lock watch --debounce 60s

SECURITY:
  - AES-256-GCM authenticated encryption (Go stdlib crypto)
  - Key stored in 1Password, retrieved via 'op read'
  - No third-party crypto dependencies
  - Key material zeroed after use`

	fmt.Println(usage)
}

// --- Flag parsing helpers ---

// ParseFlags extracts known flags from args and returns remaining positional args.
func ParseFlags(args []string, cfg *config.Config) ([]string, time.Duration) {
	var remaining []string
	debounce := 30 * time.Second

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--vault-dir":
			if i+1 < len(args) {
				cfg.VaultDir = args[i+1]
				i++
			}
		case "--repo-dir":
			if i+1 < len(args) {
				cfg.RepoDir = args[i+1]
				i++
			}
		case "--debounce":
			if i+1 < len(args) {
				if d, err := time.ParseDuration(args[i+1]); err == nil {
					debounce = d
				}
				i++
			}
		default:
			if !strings.HasPrefix(args[i], "--") {
				remaining = append(remaining, args[i])
			}
		}
	}

	return remaining, debounce
}
