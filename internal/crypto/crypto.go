// Package crypto provides AES-256-GCM authenticated encryption using only Go stdlib.
// No third-party cryptographic dependencies.
//
// File format (OBSIDIAN-LOCK v1):
//
//	MAGIC (12 bytes) || VERSION (1 byte) || FLAGS (1 byte) || NONCE (12 bytes) || CIPHERTEXT || TAG (16 bytes, appended by GCM)
//
// The nonce is randomly generated for each encryption operation.
// AES-256-GCM provides confidentiality, integrity, and authenticity in a single operation.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	// Magic bytes to identify obsidian-lock encrypted files
	Magic = "OBSIDIAN-LCK"

	// Version of the file format
	Version byte = 0x01

	// Flag bits
	FlagZstd byte = 0x01 // Payload was compressed with zstd before encryption
	FlagGzip byte = 0x02 // Payload was compressed with gzip before encryption

	// Sizes
	MagicSize   = 12
	VersionSize = 1
	FlagsSize   = 1
	NonceSize   = 12 // 96-bit nonce recommended for AES-GCM
	KeySize     = 32 // 256-bit key
	HeaderSize  = MagicSize + VersionSize + FlagsSize + NonceSize
)

var (
	ErrInvalidMagic   = errors.New("crypto: not a valid obsidian-lock file (bad magic)")
	ErrInvalidVersion = errors.New("crypto: unsupported file format version")
	ErrInvalidKey     = errors.New("crypto: key must be exactly 32 bytes (256 bits)")
	ErrDecryptFailed  = errors.New("crypto: decryption failed — authentication tag mismatch (data may be tampered)")
	ErrKeyFormat      = errors.New("crypto: key must be a 64-character hex string")
)

// ParseHexKey converts a 64-character hex string to a 32-byte key.
func ParseHexKey(hexKey string) ([]byte, error) {
	if len(hexKey) != 64 {
		return nil, fmt.Errorf("%w: got %d characters", ErrKeyFormat, len(hexKey))
	}
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyFormat, err)
	}
	return key, nil
}

// GenerateKey creates a cryptographically random 256-bit key, returned as hex.
func GenerateKey() (string, error) {
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", fmt.Errorf("crypto: failed to generate random key: %w", err)
	}
	return hex.EncodeToString(key), nil
}

// Encrypt encrypts plaintext with AES-256-GCM and writes the result to outPath.
// The flags byte is stored in the header (e.g., to indicate compression method).
func Encrypt(key []byte, plaintext []byte, flags byte, outPath string) error {
	if len(key) != KeySize {
		return ErrInvalidKey
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("crypto: failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("crypto: failed to create GCM: %w", err)
	}

	// Generate random nonce
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("crypto: failed to generate nonce: %w", err)
	}

	// Build header (authenticated as associated data by GCM)
	header := make([]byte, 0, HeaderSize)
	header = append(header, []byte(Magic)...)
	header = append(header, Version, flags)
	header = append(header, nonce...)

	// Encrypt with header as AAD — any modification to the header
	// will cause decryption to fail with an authentication error
	ciphertext := gcm.Seal(nil, nonce, plaintext, header)

	// Write to temp file, then atomic rename to avoid truncating
	// the existing encrypted file on crash or write failure
	tmpPath := outPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("crypto: failed to create output file: %w", err)
	}

	_, writeErr := f.Write(header)
	if writeErr == nil {
		_, writeErr = f.Write(ciphertext)
	}
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if closeErr := f.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		os.Remove(tmpPath)
		return writeErr
	}

	if err := os.Rename(tmpPath, outPath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("crypto: failed to finalize output file: %w", err)
	}

	return nil
}

// Decrypt reads an obsidian-lock file, verifies integrity, and returns the plaintext and flags.
func Decrypt(key []byte, inPath string) (plaintext []byte, flags byte, err error) {
	if len(key) != KeySize {
		return nil, 0, ErrInvalidKey
	}

	data, err := os.ReadFile(inPath)
	if err != nil {
		return nil, 0, fmt.Errorf("crypto: failed to read encrypted file: %w", err)
	}

	if len(data) < HeaderSize+16 { // minimum: header + at least a GCM tag
		return nil, 0, ErrInvalidMagic
	}

	// Parse header
	magic := string(data[:MagicSize])
	if subtle.ConstantTimeCompare([]byte(magic), []byte(Magic)) != 1 {
		return nil, 0, ErrInvalidMagic
	}

	version := data[MagicSize]
	if version != Version {
		return nil, 0, fmt.Errorf("%w: got v%d, expected v%d", ErrInvalidVersion, version, Version)
	}

	flags = data[MagicSize+VersionSize]
	nonce := data[MagicSize+VersionSize+FlagsSize : HeaderSize]
	ciphertext := data[HeaderSize:]

	// Decrypt
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, 0, fmt.Errorf("crypto: failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, fmt.Errorf("crypto: failed to create GCM: %w", err)
	}

	// Authenticate header + decrypt ciphertext
	header := data[:HeaderSize]
	plaintext, err = gcm.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, 0, ErrDecryptFailed
	}

	return plaintext, flags, nil
}

// Verify checks that an encrypted file can be decrypted (auth tag is valid)
// without returning the plaintext. Returns the flags byte and file size info.
func Verify(key []byte, inPath string) (flags byte, plaintextSize int, err error) {
	plaintext, flags, err := Decrypt(key, inPath)
	if err != nil {
		return 0, 0, err
	}
	size := len(plaintext)

	// Zero out plaintext immediately
	for i := range plaintext {
		plaintext[i] = 0
	}

	return flags, size, nil
}

// ZeroKey overwrites key material in memory.
// Not a guarantee against all attacks, but better than leaving it around.
func ZeroKey(key []byte) {
	for i := range key {
		key[i] = 0
	}
}
