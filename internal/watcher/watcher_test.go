package watcher

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	w := New("/tmp", nil, time.Second, func() error { return nil })
	if w == nil {
		t.Fatal("New returned nil")
	}
	if w.vaultDir != "/tmp" {
		t.Errorf("vaultDir: %q", w.vaultDir)
	}
	if w.debounce != time.Second {
		t.Errorf("debounce: %v", w.debounce)
	}
}

func TestShouldExclude(t *testing.T) {
	w := &Watcher{
		excludes: []string{".git", ".DS_Store", ".trash"},
	}

	tests := []struct {
		path     string
		excluded bool
	}{
		{".git", true},
		{".git/objects", true},
		{".DS_Store", true},
		{".trash", true},
		{"notes/idea.md", false},
		{"00-inbox/capture.md", false},
		{"", false},
		{"subdir/.DS_Store", true},
	}

	for _, tt := range tests {
		got := w.shouldExclude(tt.path)
		if got != tt.excluded {
			t.Errorf("shouldExclude(%q) = %v, want %v", tt.path, got, tt.excluded)
		}
	}
}

func TestShouldExclude_EmptyExcludes(t *testing.T) {
	w := &Watcher{excludes: nil}
	if w.shouldExclude("anything") {
		t.Error("should not exclude with nil excludes")
	}

	w2 := &Watcher{excludes: []string{}}
	if w2.shouldExclude("anything") {
		t.Error("should not exclude with empty excludes")
	}
}

func TestWatcher_StartStop(t *testing.T) {
	dir := t.TempDir()

	var callCount atomic.Int32
	handler := func() error {
		callCount.Add(1)
		return nil
	}

	w := New(dir, []string{".git"}, 100*time.Millisecond, handler)

	if err := w.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Create a file to trigger the watcher
	testFile := filepath.Join(dir, "test.md")
	os.WriteFile(testFile, []byte("hello"), 0644)

	// Wait for debounce + processing
	time.Sleep(500 * time.Millisecond)

	w.Stop()

	count := callCount.Load()
	if count == 0 {
		t.Error("handler was never called after file creation")
	}
}

func TestWatcher_Debounce(t *testing.T) {
	dir := t.TempDir()

	var callCount atomic.Int32
	handler := func() error {
		callCount.Add(1)
		return nil
	}

	// Long debounce
	w := New(dir, nil, 500*time.Millisecond, handler)

	if err := w.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Write multiple files rapidly
	for i := 0; i < 5; i++ {
		f := filepath.Join(dir, "file"+string(rune('a'+i))+".md")
		os.WriteFile(f, []byte("content"), 0644)
		time.Sleep(50 * time.Millisecond)
	}

	// Wait for debounce to fire
	time.Sleep(800 * time.Millisecond)

	w.Stop()

	count := callCount.Load()
	// Should have been called only once (debounced), not 5 times
	if count != 1 {
		t.Errorf("expected handler called once (debounced), got %d", count)
	}
}

func TestWatcher_ExcludesIgnored(t *testing.T) {
	dir := t.TempDir()
	gitDir := filepath.Join(dir, ".git")
	os.MkdirAll(gitDir, 0755)

	var callCount atomic.Int32
	handler := func() error {
		callCount.Add(1)
		return nil
	}

	w := New(dir, []string{".git"}, 100*time.Millisecond, handler)

	if err := w.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Write to excluded dir — should NOT trigger handler
	os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref"), 0644)

	time.Sleep(400 * time.Millisecond)

	w.Stop()

	count := callCount.Load()
	if count != 0 {
		t.Errorf("handler should not be called for excluded dirs, got %d calls", count)
	}
}

func TestWatcher_NonexistentDir(t *testing.T) {
	w := New("/nonexistent/path", nil, time.Second, func() error { return nil })
	err := w.Start()
	if err == nil {
		w.Stop()
		t.Fatal("expected error for nonexistent directory")
	}
}

func TestWatcher_NewSubdirectory(t *testing.T) {
	dir := t.TempDir()

	var callCount atomic.Int32
	handler := func() error {
		callCount.Add(1)
		return nil
	}

	w := New(dir, nil, 100*time.Millisecond, handler)

	if err := w.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Create a new subdirectory and file in it
	subDir := filepath.Join(dir, "newdir")
	os.MkdirAll(subDir, 0755)
	time.Sleep(200 * time.Millisecond)

	// Write to the new subdirectory
	os.WriteFile(filepath.Join(subDir, "note.md"), []byte("new note"), 0644)
	time.Sleep(400 * time.Millisecond)

	w.Stop()

	count := callCount.Load()
	if count == 0 {
		t.Error("handler should be called for files in new subdirectories")
	}
}
