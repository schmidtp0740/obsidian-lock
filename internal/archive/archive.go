// Package archive handles tar+compression of the Obsidian vault directory.
// Uses Go stdlib tar and gzip. Optionally shells out to zstd if available.
package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	lockcrypto "github.com/schmidtp0740/obsidian-lock/internal/crypto"
)

// Default exclusions for Obsidian vaults
var DefaultExcludes = []string{
	".obsidian/workspace.json",
	".obsidian/workspace-mobile.json",
	".trash",
	".DS_Store",
	"Thumbs.db",
	".git",
}

// shouldExclude checks if a path (relative to vault root) should be skipped.
func shouldExclude(relPath string, excludes []string) bool {
	for _, exc := range excludes {
		if relPath == exc || strings.HasPrefix(relPath, exc+"/") || strings.HasSuffix(relPath, "/"+exc) {
			return true
		}
		// Also match basename
		if filepath.Base(relPath) == exc {
			return true
		}
	}
	return false
}

// CreateTar creates a tar archive of the vault directory in memory.
func CreateTar(vaultDir string, excludes []string) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)

	vaultDir = filepath.Clean(vaultDir)
	baseDir := filepath.Base(vaultDir)

	err := filepath.WalkDir(vaultDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(vaultDir, path)
		if err != nil {
			return err
		}

		if shouldExclude(relPath, excludes) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return err
		}

		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}

		// Use vault basename as the root directory in the archive
		header.Name = filepath.Join(baseDir, relPath)

		if err := tw.WriteHeader(header); err != nil {
			return err
		}

		if !d.IsDir() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			if _, err := io.Copy(tw, f); err != nil {
				return err
			}
		}

		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("archive: failed to create tar: %w", err)
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("archive: failed to close tar: %w", err)
	}

	return buf.Bytes(), nil
}

// ExtractTar extracts a tar archive to the given parent directory.
// The archive should contain a single root directory (the vault).
func ExtractTar(tarData []byte, parentDir string) error {
	tr := tar.NewReader(bytes.NewReader(tarData))

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("archive: failed to read tar entry: %w", err)
		}

		target := filepath.Join(parentDir, header.Name)

		// Security: prevent path traversal
		// Add separator suffix to avoid prefix false positives (e.g., /tmp/extract vs /tmp/extracted)
		cleanTarget := filepath.Clean(target) + string(filepath.Separator)
		cleanParent := filepath.Clean(parentDir) + string(filepath.Separator)
		if !strings.HasPrefix(cleanTarget, cleanParent) {
			return fmt.Errorf("archive: illegal file path (path traversal): %s", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(header.Mode)); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(header.Mode))
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			f.Close()
		case tar.TypeSymlink:
			// Reject absolute symlink targets — filepath.Join discards the
			// prefix when the second arg is absolute, bypassing the prefix check
			if filepath.IsAbs(header.Linkname) {
				return fmt.Errorf("archive: absolute symlink path not allowed: %s -> %s", header.Name, header.Linkname)
			}
			// Validate symlink target doesn't escape parent directory
			linkTarget := filepath.Join(filepath.Dir(target), header.Linkname)
			cleanLink := filepath.Clean(linkTarget) + string(filepath.Separator)
			if !strings.HasPrefix(cleanLink, cleanParent) {
				return fmt.Errorf("archive: symlink escapes extraction dir: %s -> %s", header.Name, header.Linkname)
			}
			os.Remove(target) // remove if exists
			if err := os.Symlink(header.Linkname, target); err != nil {
				return err
			}
		case tar.TypeLink:
			if filepath.IsAbs(header.Linkname) {
				return fmt.Errorf("archive: absolute hard link path not allowed: %s -> %s", header.Name, header.Linkname)
			}
			linkTarget := filepath.Join(parentDir, header.Linkname)
			cleanLink := filepath.Clean(linkTarget) + string(filepath.Separator)
			if !strings.HasPrefix(cleanLink, cleanParent) {
				return fmt.Errorf("archive: hard link escapes extraction dir: %s -> %s", header.Name, header.Linkname)
			}
			if err := os.Link(linkTarget, target); err != nil {
				return err
			}
		default:
			// Skip unsupported file types (devices, pipes, etc.)
			continue
		}
	}

	return nil
}

// Compress compresses data. Tries zstd first (if available), falls back to gzip.
// Returns compressed data and the flag indicating which method was used.
func Compress(data []byte) ([]byte, byte, error) {
	// Try zstd first (better ratio for text)
	if compressed, err := compressZstd(data); err == nil {
		return compressed, lockcrypto.FlagZstd, nil
	}

	// Fall back to gzip (stdlib, always available)
	compressed, err := compressGzip(data)
	if err != nil {
		return nil, 0, err
	}
	return compressed, lockcrypto.FlagGzip, nil
}

// Decompress decompresses data based on the flags byte.
func Decompress(data []byte, flags byte) ([]byte, error) {
	switch {
	case flags&lockcrypto.FlagZstd != 0:
		return decompressZstd(data)
	case flags&lockcrypto.FlagGzip != 0:
		return decompressGzip(data)
	default:
		// No compression
		return data, nil
	}
}

func compressZstd(data []byte) ([]byte, error) {
	zstdPath, err := exec.LookPath("zstd")
	if err != nil {
		return nil, fmt.Errorf("zstd not found")
	}

	cmd := exec.Command(zstdPath, "-19", "-T0", "--stdout")
	cmd.Stdin = bytes.NewReader(data)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("zstd compression failed: %w", err)
	}

	return out.Bytes(), nil
}

func decompressZstd(data []byte) ([]byte, error) {
	zstdPath, err := exec.LookPath("zstd")
	if err != nil {
		return nil, fmt.Errorf("zstd not found (required to decompress this vault)")
	}

	cmd := exec.Command(zstdPath, "-d", "--stdout")
	cmd.Stdin = bytes.NewReader(data)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("zstd decompression failed: %w", err)
	}

	return out.Bytes(), nil
}

func compressGzip(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decompressGzip(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}
