package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"time"
)

// ErrSeedOverlapsWorkspace reports a seed directory that holds the
// workspace, so that snapshotting it would copy it into itself.
var ErrSeedOverlapsWorkspace = errors.New("the directory holds the workspace, so it would be copied into itself")

const (
	identityDir = "identity"
	filesDir    = "files"

	// filesMode is the mode of FilesDir, which only sftpit's own user can
	// reach.
	filesMode = 0o700
)

// Workspace is a temporary directory that holds what sftpit makes while it
// serves: host keys of its own, a copy of the seed, and the files clients
// see unless a directory of the host's is served instead. Close deletes it.
type Workspace struct {
	dir  string
	root *os.Root
}

// NewWorkspace makes a workspace in a new temporary directory.
func NewWorkspace() (*Workspace, error) {
	dir, err := os.MkdirTemp("", "sftpit-")
	if err != nil {
		return nil, fmt.Errorf("server: create workspace: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err == nil {
		err = root.Mkdir(filesDir, filesMode)
		if err != nil {
			root.Close()
		}
	}
	if err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("server: create workspace: %w", err)
	}
	return &Workspace{dir: dir, root: root}, nil
}

// Dir returns the workspace's directory.
func (w *Workspace) Dir() string { return w.dir }

// IdentityDir returns the directory for the workspace's own host keys.
func (w *Workspace) IdentityDir() string { return filepath.Join(w.dir, identityDir) }

// FilesDir returns the directory of the files that clients see, unless a
// directory of the host's is served instead.
func (w *Workspace) FilesDir() string { return filepath.Join(w.dir, filesDir) }

// clearFiles deletes everything in FilesDir, and gives FilesDir back its
// own mode and a fresh time, which clients can change, since it is the root
// of their files. It keeps FilesDir itself, which the epoch's backend holds
// open.
func (w *Workspace) clearFiles() error {
	if err := w.root.Chmod(filesDir, filesMode); err != nil {
		return fmt.Errorf("server: clear the files: %w", err)
	}
	entries, err := fs.ReadDir(w.root.FS(), filesDir)
	if err != nil {
		return fmt.Errorf("server: clear the files: %w", err)
	}
	for _, e := range entries {
		if err := removeAll(w.root, path.Join(filesDir, e.Name())); err != nil {
			return fmt.Errorf("server: clear the files: %w", err)
		}
	}
	now := time.Now()
	if err := w.root.Chtimes(filesDir, now, now); err != nil {
		return fmt.Errorf("server: clear the files: %w", err)
	}
	return nil
}

// Close deletes the workspace.
func (w *Workspace) Close() error {
	err := errors.Join(makeRemovable(w.root, "."), w.root.Close(), os.RemoveAll(w.dir))
	if err != nil {
		return fmt.Errorf("server: close workspace: %w", err)
	}
	return nil
}

// removeAll removes name, relative to root, and everything under it.
func removeAll(root *os.Root, name string) error {
	if err := makeRemovable(root, name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return root.RemoveAll(name)
}

// makeRemovable gives the owner full access to name, relative to root, and
// to every directory under it. A client can leave a directory that cannot
// be listed or written, whose entries could not otherwise be removed.
func makeRemovable(root *os.Root, name string) error {
	return fs.WalkDir(root.FS(), name, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			err = root.Chmod(p, 0o700)
		}
		return err
	})
}
