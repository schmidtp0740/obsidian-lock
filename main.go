// obsidian-lock — Encrypt your Obsidian vault for GitHub storage.
//
// AES-256-GCM authenticated encryption using only Go stdlib crypto.
// Key management via 1Password CLI (`op`).
//
// Zero third-party cryptographic dependencies.
package main

import (
	"fmt"
	"os"

	"github.com/schmidtp0740/obsidian-lock/cmd"
	"github.com/schmidtp0740/obsidian-lock/internal/config"
)

var version = "dev" // Set at build time via -ldflags

func main() {
	if len(os.Args) < 2 {
		cmd.PrintUsage()
		os.Exit(0)
	}

	command := os.Args[1]

	if command == "version" || command == "--version" || command == "-v" {
		fmt.Printf("obsidian-lock %s\n", version)
		os.Exit(0)
	}

	if command == "help" || command == "--help" || command == "-h" {
		cmd.PrintUsage()
		os.Exit(0)
	}

	// Load config
	cwd, _ := os.Getwd()
	cfg, err := config.Load(cwd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(1)
	}

	// Parse flags (may override config values)
	_, debounce := cmd.ParseFlags(os.Args[2:], &cfg)

	// Dispatch command
	switch command {
	case "setup":
		err = cmd.Setup(cfg)
	case "encrypt", "seal":
		err = cmd.Encrypt(cfg)
	case "decrypt", "open":
		err = cmd.Decrypt(cfg)
	case "verify", "check":
		err = cmd.Verify(cfg)
	case "diff":
		err = cmd.Diff(cfg)
	case "sync":
		err = cmd.Sync(cfg)
	case "watch":
		err = cmd.Watch(cfg, debounce)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", command)
		cmd.PrintUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "\nError: %v\n", err)
		os.Exit(1)
	}
}
