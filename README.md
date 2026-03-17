# obsidian-lock

Encrypt your Obsidian vault into a single opaque blob for GitHub storage.

- **AES-256-GCM** authenticated encryption (Go stdlib `crypto/aes`, `crypto/cipher` — zero third-party crypto)
- **1Password CLI** integration for key management (`op read`)
- Single encrypted file on GitHub — no filenames, no structure, no metadata leaked
- Auto-sync daemon with filesystem watching

## Trust Chain

This tool depends on exactly **two external entities** for security:


| Component                        | Source                | Audited?                                                   |
| -------------------------------- | --------------------- | ---------------------------------------------------------- |
| Go `crypto/aes`, `crypto/cipher` | Go standard library   | Yes — maintained by Go security team                       |
| 1Password CLI (`op`)             | AgileBits (1Password) | Yes — SOC 2 Type II, third-party audits published          |
| `fsnotify`                       | Open source           | Used for file watching only — never touches crypto or keys |


No third-party cryptographic code. No age, no GPG, no plugins.

## Install

```bash
go install github.com/schmidtp0740/obsidian-lock@latest
```

Or build from source:

```bash
git clone https://github.com/schmidtp0740/obsidian-lock.git
cd obsidian-lock
make build
```

### Prerequisites

Go 1.22+, [1Password CLI](https://developer.1password.com/docs/cli/) (`op`), `zstd` (optional)

## Quick Start

```bash
# 1. cd into your Obsidian vault (or pass --vault-dir)
cd ~/my-obsidian-vault

# 2. Set up (generates key, stores in 1Password, creates config)
obsidian-lock setup

# 3. Encrypt your vault
obsidian-lock encrypt

# Or point to a vault anywhere:
obsidian-lock encrypt --vault-dir ~/Documents/my-vault

# 4. Decrypt it back
obsidian-lock decrypt

# 5. Verify integrity without decrypting
obsidian-lock verify

# 6. See what changed since last encryption
obsidian-lock diff

# 7. Encrypt + git commit + push in one step
obsidian-lock sync

# 8. Auto-encrypt when files change
obsidian-lock watch --debounce 60s
```

## Configuration

`obsidian-lock setup` creates `.obsidian-lock.yaml`:

```yaml
vault_dir: "."              # Path to your Obsidian vault (defaults to current directory)
encrypted_file: "vault.enc"
repo_dir: ""                # Path to the git repo with the encrypted blob (defaults to current directory)

# 1Password settings
op_vault: "Personal"
op_item: "Obsidian Vault Encryption Key"
op_field: "encryption-key"

# Files/directories to exclude from the archive
excludes:
  - ".obsidian/workspace.json"
  - ".obsidian/workspace-mobile.json"
  - ".trash"
  - ".DS_Store"
  - "Thumbs.db"
  - ".git"
```

## File Format

```
OBSIDIAN-LCK (12 bytes magic)
Version      (1 byte: 0x01)
Flags        (1 byte: 0x01=zstd, 0x02=gzip)
Nonce        (12 bytes: random per encryption)
Ciphertext   (variable: AES-256-GCM encrypted tar archive)
GCM Tag      (16 bytes: authentication tag, appended by GCM)
```

## Commands


| Command            | Description                                            |
| ------------------ | ------------------------------------------------------ |
| `setup`            | Generate AES-256 key, store in 1Password, write config |
| `encrypt` / `seal` | Compress + encrypt vault → single blob                 |
| `decrypt` / `open` | Decrypt blob → extract vault                           |
| `verify` / `check` | Verify integrity (auth tag) without decrypting         |
| `diff`             | Compare current vault to last encrypted version        |
| `sync`             | encrypt → git add → git commit → git push              |
| `watch`            | Daemon: auto-encrypt on filesystem changes             |


## GitHub Repository Structure

After setup, your GitHub repo contains:

```
obsidian-vault-encrypted/
├── .obsidian-lock.yaml    # Config (commit this)
├── vault.enc              # THE encrypted blob
├── .gitignore
└── README.md
```

That's it. One opaque binary file. Anyone browsing your repo sees nothing useful.

## Security

- **Encryption**: AES-256-GCM (authenticated encryption with associated data)
- **Key derivation**: 256-bit random key via `crypto/rand` (OS entropy)
- **Nonce**: 96-bit random nonce generated per encryption (never reused with the same key)
- **Integrity**: GCM authentication tag detects any tampering
- **Key storage**: 1Password Secure Note, retrieved via `op read` with biometric auth
- **Key zeroing**: Key material is overwritten in memory after use
- **No key on disk**: The encryption key never touches the filesystem

## License

MIT