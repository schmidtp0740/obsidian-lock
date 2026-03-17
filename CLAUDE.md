# CLAUDE.md

## Build & Test

```bash
make build          # go build with version ldflags → ./obsidian-lock
make test           # go test ./... -v -count=1
go test ./internal/crypto/ -v -count=1 -run TestEncryptDecrypt  # single test
make lint           # go vet ./...
```

## Architecture

```
main.go              CLI entrypoint: parses os.Args, loads config, dispatches to cmd/
cmd/commands.go      All commands (setup, encrypt, decrypt, verify, diff, sync, watch)
internal/
  config/            .obsidian-lock.yaml loader with custom YAML parser (no yaml.v3 dep)
  crypto/            AES-256-GCM encrypt/decrypt, stdlib-only (crypto/aes, crypto/cipher)
  archive/           tar + compress (zstd via shell-out, gzip stdlib fallback)
  onepassword/       1Password CLI (`op`) integration for key storage/retrieval
  watcher/           fsnotify-based file watcher with debounce for auto-encrypt
```

**Data flow (encrypt):** vault dir → `archive.CreateTar` → `archive.Compress` (zstd||gzip) → `crypto.Encrypt` (AES-256-GCM) → `vault.enc`

**File format:** `OBSIDIAN-LCK` magic (12B) || version (1B) || flags (1B) || nonce (12B) || ciphertext || GCM tag (16B)

## Key Design Decisions

- **Stdlib-only crypto:** AES-256-GCM via `crypto/aes` + `crypto/cipher`. Zero third-party crypto deps.
- **Custom YAML parser:** `config/config.go:parseYAML` handles flat key:value and simple lists to avoid the `gopkg.in/yaml.v3` dependency.
- **Compression strategy:** Tries `zstd -19` via shell-out first (better ratio for text), falls back to stdlib `compress/gzip`. Flag byte in file header records which method was used.
- **1Password integration:** Keys stored as Secure Notes, retrieved via `op read op://vault/item/field`. Biometric auth handled by `op` CLI.
- **Key hygiene:** `crypto.ZeroKey` overwrites key bytes after use; hex key strings also zeroed.
- **Only external dep:** `github.com/fsnotify/fsnotify` for watch mode.
