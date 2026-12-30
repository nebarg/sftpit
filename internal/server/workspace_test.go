package server_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/nebarg/sftpit/internal/server"
)

func TestAWorkspaceIsDeletedOnClose(t *testing.T) {
	w, err := server.NewWorkspace()
	if err != nil {
		t.Fatalf("NewWorkspace: %v", err)
	}
	if info, err := os.Stat(w.FilesDir()); err != nil || !info.IsDir() {
		t.Fatalf("the workspace has no files directory (%v)", err)
	}
	// A client can leave a directory that cannot be written or listed.
	locked := filepath.Join(w.FilesDir(), "locked")
	if err := os.MkdirAll(filepath.Join(locked, "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "inner", "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(locked, "inner"), locked} {
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
	}

	if err := w.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if _, err := os.Stat(w.Dir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("workspace %s still exists after Close (%v)", w.Dir(), err)
	}
}
