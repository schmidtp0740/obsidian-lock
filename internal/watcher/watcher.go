// Package watcher provides filesystem watching for auto-sync.
// Uses fsnotify to detect changes in the vault directory.
package watcher

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Handler is called when vault changes are detected after the debounce period.
type Handler func() error

// Watcher monitors the vault directory for changes.
type Watcher struct {
	vaultDir  string
	excludes  []string
	handler   Handler
	debounce  time.Duration
	fsWatcher *fsnotify.Watcher

	mu        sync.Mutex
	handlerMu sync.Mutex
	timer     *time.Timer
	stopCh    chan struct{}
	stoppedCh chan struct{}
}

// New creates a new vault watcher.
// debounce controls how long to wait after the last change before triggering the handler.
func New(vaultDir string, excludes []string, debounce time.Duration, handler Handler) *Watcher {
	return &Watcher{
		vaultDir:  vaultDir,
		excludes:  excludes,
		handler:   handler,
		debounce:  debounce,
		stopCh:    make(chan struct{}),
		stoppedCh: make(chan struct{}),
	}
}

// Start begins watching the vault directory for changes.
func (w *Watcher) Start() error {
	// Verify the vault directory exists before setting up the watcher
	if _, err := os.Stat(w.vaultDir); os.IsNotExist(err) {
		return fmt.Errorf("watcher: vault directory does not exist: %s", w.vaultDir)
	}

	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("watcher: failed to create fsnotify watcher: %w", err)
	}
	w.fsWatcher = fsw

	// Walk the vault directory and add all subdirectories
	err = filepath.WalkDir(w.vaultDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // skip errored paths
		}
		if !d.IsDir() {
			return nil
		}

		rel, _ := filepath.Rel(w.vaultDir, path)
		if w.shouldExclude(rel) {
			return filepath.SkipDir
		}

		return fsw.Add(path)
	})
	if err != nil {
		fsw.Close()
		return fmt.Errorf("watcher: failed to walk vault directory: %w", err)
	}

	go w.loop()

	return nil
}

// Stop gracefully stops the watcher.
func (w *Watcher) Stop() {
	close(w.stopCh)
	<-w.stoppedCh
	if w.fsWatcher != nil {
		w.fsWatcher.Close()
	}
}

func (w *Watcher) loop() {
	defer close(w.stoppedCh)

	for {
		select {
		case <-w.stopCh:
			return

		case event, ok := <-w.fsWatcher.Events:
			if !ok {
				return
			}

			// Skip excluded paths
			rel, _ := filepath.Rel(w.vaultDir, event.Name)
			if w.shouldExclude(rel) {
				continue
			}

			// If a new directory was created, watch it too
			if event.Has(fsnotify.Create) {
				if info, err := os.Stat(event.Name); err == nil && info.IsDir() {
					w.fsWatcher.Add(event.Name)
				}
			}

			// Debounce: reset timer on every event
			w.mu.Lock()
			if w.timer != nil {
				w.timer.Stop()
			}
			w.timer = time.AfterFunc(w.debounce, func() {
				w.handlerMu.Lock()
				defer w.handlerMu.Unlock()
				log.Printf("[obsidian-lock] Changes detected, encrypting...")
				if err := w.handler(); err != nil {
					log.Printf("[obsidian-lock] Auto-sync error: %v", err)
				} else {
					log.Printf("[obsidian-lock] Auto-sync complete.")
				}
			})
			w.mu.Unlock()

		case err, ok := <-w.fsWatcher.Errors:
			if !ok {
				return
			}
			log.Printf("[obsidian-lock] Watcher error: %v", err)
		}
	}
}

func (w *Watcher) shouldExclude(relPath string) bool {
	for _, exc := range w.excludes {
		if relPath == exc || strings.HasPrefix(relPath, exc+"/") || filepath.Base(relPath) == exc {
			return true
		}
	}
	return false
}
