package crypto

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// helper: generate a valid 32-byte key for tests
func testKey(t *testing.T) []byte {
	t.Helper()
	hexKey, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	key, err := ParseHexKey(hexKey)
	if err != nil {
		t.Fatalf("ParseHexKey failed: %v", err)
	}
	return key
}

// ---- GenerateKey ----

func TestGenerateKey_Length(t *testing.T) {
	hexKey, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(hexKey) != 64 {
		t.Errorf("expected 64 hex chars, got %d", len(hexKey))
	}
	// Must be valid hex
	_, err = hex.DecodeString(hexKey)
	if err != nil {
		t.Errorf("not valid hex: %v", err)
	}
}

func TestGenerateKey_Unique(t *testing.T) {
	k1, _ := GenerateKey()
	k2, _ := GenerateKey()
	if k1 == k2 {
		t.Error("two generated keys should not be identical")
	}
}

// ---- ParseHexKey ----

func TestParseHexKey_Valid(t *testing.T) {
	hexKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	key, err := ParseHexKey(hexKey)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(key) != KeySize {
		t.Errorf("expected %d bytes, got %d", KeySize, len(key))
	}
}

func TestParseHexKey_TooShort(t *testing.T) {
	_, err := ParseHexKey("abcd")
	if err == nil {
		t.Fatal("expected error for short key")
	}
}

func TestParseHexKey_TooLong(t *testing.T) {
	_, err := ParseHexKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef00")
	if err == nil {
		t.Fatal("expected error for long key")
	}
}

func TestParseHexKey_InvalidHex(t *testing.T) {
	_, err := ParseHexKey("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")
	if err == nil {
		t.Fatal("expected error for non-hex string")
	}
}

func TestParseHexKey_Empty(t *testing.T) {
	_, err := ParseHexKey("")
	if err == nil {
		t.Fatal("expected error for empty string")
	}
}

// ---- Encrypt / Decrypt roundtrip ----

func TestEncryptDecrypt_Roundtrip(t *testing.T) {
	key := testKey(t)
	plaintext := []byte("Hello, Obsidian vault! This is a test of AES-256-GCM encryption.")
	flags := FlagGzip

	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "test.enc")

	// Encrypt
	if err := Encrypt(key, plaintext, flags, encPath); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// File should exist
	info, err := os.Stat(encPath)
	if err != nil {
		t.Fatalf("encrypted file not found: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("encrypted file is empty")
	}

	// Decrypt
	got, gotFlags, err := Decrypt(key, encPath)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(got, plaintext) {
		t.Errorf("plaintext mismatch:\n  got:  %q\n  want: %q", got, plaintext)
	}
	if gotFlags != flags {
		t.Errorf("flags mismatch: got %d, want %d", gotFlags, flags)
	}
}

func TestEncryptDecrypt_EmptyPlaintext(t *testing.T) {
	key := testKey(t)
	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "empty.enc")

	if err := Encrypt(key, []byte{}, 0x00, encPath); err != nil {
		t.Fatalf("Encrypt empty: %v", err)
	}

	got, flags, err := Decrypt(key, encPath)
	if err != nil {
		t.Fatalf("Decrypt empty: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected empty plaintext, got %d bytes", len(got))
	}
	if flags != 0x00 {
		t.Errorf("expected flags 0x00, got 0x%02x", flags)
	}
}

func TestEncryptDecrypt_LargePlaintext(t *testing.T) {
	key := testKey(t)
	// 1MB of data
	plaintext := make([]byte, 1<<20)
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}

	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "large.enc")

	if err := Encrypt(key, plaintext, FlagZstd, encPath); err != nil {
		t.Fatalf("Encrypt large: %v", err)
	}

	got, _, err := Decrypt(key, encPath)
	if err != nil {
		t.Fatalf("Decrypt large: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Error("large plaintext roundtrip mismatch")
	}
}

func TestEncryptDecrypt_AllFlags(t *testing.T) {
	key := testKey(t)
	plaintext := []byte("test")
	tmpDir := t.TempDir()

	for _, flags := range []byte{0x00, FlagZstd, FlagGzip, FlagZstd | FlagGzip} {
		encPath := filepath.Join(tmpDir, "flags.enc")
		if err := Encrypt(key, plaintext, flags, encPath); err != nil {
			t.Fatalf("Encrypt flags=0x%02x: %v", flags, err)
		}
		_, gotFlags, err := Decrypt(key, encPath)
		if err != nil {
			t.Fatalf("Decrypt flags=0x%02x: %v", flags, err)
		}
		if gotFlags != flags {
			t.Errorf("flags roundtrip: got 0x%02x, want 0x%02x", gotFlags, flags)
		}
	}
}

func TestEncrypt_UniqueNonce(t *testing.T) {
	key := testKey(t)
	plaintext := []byte("same data")
	tmpDir := t.TempDir()

	path1 := filepath.Join(tmpDir, "a.enc")
	path2 := filepath.Join(tmpDir, "b.enc")

	Encrypt(key, plaintext, 0, path1)
	Encrypt(key, plaintext, 0, path2)

	d1, _ := os.ReadFile(path1)
	d2, _ := os.ReadFile(path2)

	// Nonce is at offset MagicSize+VersionSize+FlagsSize, length NonceSize
	nonce1 := d1[MagicSize+VersionSize+FlagsSize : HeaderSize]
	nonce2 := d2[MagicSize+VersionSize+FlagsSize : HeaderSize]

	if bytes.Equal(nonce1, nonce2) {
		t.Error("two encryptions produced the same nonce — this should be astronomically unlikely")
	}
}

// ---- Decrypt error cases ----

func TestDecrypt_WrongKey(t *testing.T) {
	key1 := testKey(t)
	key2 := testKey(t)
	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "wrong-key.enc")

	Encrypt(key1, []byte("secret"), 0, encPath)

	_, _, err := Decrypt(key2, encPath)
	if err == nil {
		t.Fatal("expected error when decrypting with wrong key")
	}
	if err != ErrDecryptFailed {
		t.Errorf("expected ErrDecryptFailed, got: %v", err)
	}
}

func TestDecrypt_InvalidKey(t *testing.T) {
	_, _, err := Decrypt([]byte("short"), "/dev/null")
	if err != ErrInvalidKey {
		t.Errorf("expected ErrInvalidKey, got: %v", err)
	}
}

func TestDecrypt_BadMagic(t *testing.T) {
	tmpDir := t.TempDir()
	badFile := filepath.Join(tmpDir, "bad-magic.enc")
	// Write garbage that's large enough
	os.WriteFile(badFile, make([]byte, HeaderSize+32), 0644)

	key := testKey(t)
	_, _, err := Decrypt(key, badFile)
	if err != ErrInvalidMagic {
		t.Errorf("expected ErrInvalidMagic, got: %v", err)
	}
}

func TestDecrypt_TooSmall(t *testing.T) {
	tmpDir := t.TempDir()
	tinyFile := filepath.Join(tmpDir, "tiny.enc")
	os.WriteFile(tinyFile, []byte("small"), 0644)

	key := testKey(t)
	_, _, err := Decrypt(key, tinyFile)
	if err != ErrInvalidMagic {
		t.Errorf("expected ErrInvalidMagic for tiny file, got: %v", err)
	}
}

func TestDecrypt_BadVersion(t *testing.T) {
	key := testKey(t)
	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "good.enc")

	Encrypt(key, []byte("data"), 0, encPath)

	// Corrupt the version byte
	data, _ := os.ReadFile(encPath)
	data[MagicSize] = 0xFF // invalid version
	badPath := filepath.Join(tmpDir, "bad-version.enc")
	os.WriteFile(badPath, data, 0644)

	_, _, err := Decrypt(key, badPath)
	if err == nil {
		t.Fatal("expected error for bad version")
	}
}

func TestDecrypt_TamperedCiphertext(t *testing.T) {
	key := testKey(t)
	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "tampered.enc")

	Encrypt(key, []byte("important data"), 0, encPath)

	// Flip a byte in the ciphertext
	data, _ := os.ReadFile(encPath)
	data[HeaderSize+5] ^= 0xFF
	os.WriteFile(encPath, data, 0644)

	_, _, err := Decrypt(key, encPath)
	if err != ErrDecryptFailed {
		t.Errorf("expected ErrDecryptFailed for tampered data, got: %v", err)
	}
}

func TestDecrypt_FileNotFound(t *testing.T) {
	key := testKey(t)
	_, _, err := Decrypt(key, "/nonexistent/path/file.enc")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

// ---- Encrypt error cases ----

func TestEncrypt_InvalidKey(t *testing.T) {
	err := Encrypt([]byte("short"), []byte("data"), 0, "/tmp/test.enc")
	if err != ErrInvalidKey {
		t.Errorf("expected ErrInvalidKey, got: %v", err)
	}
}

func TestEncrypt_BadPath(t *testing.T) {
	key := testKey(t)
	err := Encrypt(key, []byte("data"), 0, "/nonexistent/dir/file.enc")
	if err == nil {
		t.Fatal("expected error for bad output path")
	}
}

// ---- Verify ----

func TestVerify_Valid(t *testing.T) {
	key := testKey(t)
	plaintext := []byte("verify me")
	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "verify.enc")

	Encrypt(key, plaintext, FlagGzip, encPath)

	flags, size, err := Verify(key, encPath)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if flags != FlagGzip {
		t.Errorf("flags: got 0x%02x, want 0x%02x", flags, FlagGzip)
	}
	if size != len(plaintext) {
		t.Errorf("size: got %d, want %d", size, len(plaintext))
	}
}

func TestVerify_Tampered(t *testing.T) {
	key := testKey(t)
	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "verify-bad.enc")

	Encrypt(key, []byte("data"), 0, encPath)

	data, _ := os.ReadFile(encPath)
	data[len(data)-1] ^= 0xFF // corrupt tag
	os.WriteFile(encPath, data, 0644)

	_, _, err := Verify(key, encPath)
	if err == nil {
		t.Fatal("expected Verify to fail on tampered file")
	}
}

func TestVerify_WrongKey(t *testing.T) {
	key1 := testKey(t)
	key2 := testKey(t)
	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "verify-wrong.enc")

	Encrypt(key1, []byte("secret"), 0, encPath)

	_, _, err := Verify(key2, encPath)
	if err != ErrDecryptFailed {
		t.Errorf("expected ErrDecryptFailed, got: %v", err)
	}
}

// ---- ZeroKey ----

func TestZeroKey(t *testing.T) {
	key := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	ZeroKey(key)
	for i, b := range key {
		if b != 0 {
			t.Errorf("key[%d] = 0x%02x, expected 0x00", i, b)
		}
	}
}

func TestZeroKey_Empty(t *testing.T) {
	// Should not panic
	ZeroKey([]byte{})
	ZeroKey(nil)
}

// ---- File format structure ----

func TestFileFormat_Header(t *testing.T) {
	key := testKey(t)
	tmpDir := t.TempDir()
	encPath := filepath.Join(tmpDir, "format.enc")

	Encrypt(key, []byte("test"), FlagZstd, encPath)

	data, _ := os.ReadFile(encPath)

	// Check magic
	if string(data[:MagicSize]) != Magic {
		t.Errorf("magic: got %q, want %q", data[:MagicSize], Magic)
	}

	// Check version
	if data[MagicSize] != Version {
		t.Errorf("version: got %d, want %d", data[MagicSize], Version)
	}

	// Check flags
	if data[MagicSize+VersionSize] != FlagZstd {
		t.Errorf("flags: got 0x%02x, want 0x%02x", data[MagicSize+VersionSize], FlagZstd)
	}

	// Total size should be header + ciphertext + GCM tag (16 bytes)
	// Ciphertext is same length as plaintext for GCM
	expectedMin := HeaderSize + len("test") + 16
	if len(data) < expectedMin {
		t.Errorf("file too small: %d bytes, expected at least %d", len(data), expectedMin)
	}
}

// ---- Constants ----

func TestConstants(t *testing.T) {
	if MagicSize != len(Magic) {
		t.Errorf("MagicSize (%d) != len(Magic) (%d)", MagicSize, len(Magic))
	}
	if HeaderSize != MagicSize+VersionSize+FlagsSize+NonceSize {
		t.Errorf("HeaderSize mismatch")
	}
	if KeySize != 32 {
		t.Errorf("KeySize should be 32, got %d", KeySize)
	}
	if NonceSize != 12 {
		t.Errorf("NonceSize should be 12, got %d", NonceSize)
	}
}
