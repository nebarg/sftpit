package runs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/nebarg/sftpit/internal/backend"
)

// seedDir holds the snapshot of the seed in a workspace.
const seedDir = "seed"

// fixtureSnapshot is a snapshot of the seed that each run starts from: a
// copy of the seed's files, and what they were when copied.
type fixtureSnapshot struct {
	dir string

	// source is the directory the snapshot was taken from.
	source string

	// files describe the snapshot's regular files, in lexical order.
	files []seedFile
}

// seedFile describes a regular file of a snapshot, by its slash-separated
// path.
type seedFile struct {
	path    string
	modTime string
	size    int64
	sha256  string
}

// snapshotSeed copies the directories and regular files under the host
// directory src into the workspace, with their permission bits and
// modification times, and describes each file with its size and SHA-256.
// Runs restore their files from the snapshot, so later changes to src reach
// none of them. An entry that is neither a directory nor a regular file is
// an error wrapping backend.ErrUnsupportedFile, and a src that holds the
// workspace is refused with ErrSeedOverlapsWorkspace, and a src that does
// not exist with an error wrapping fs.ErrNotExist. An empty src takes no
// snapshot and returns nil.
func (w *Workspace) snapshotSeed(src string) (*fixtureSnapshot, error) {
	if src == "" {
		return nil, nil
	}
	if _, err := os.Stat(src); err != nil {
		return nil, fmt.Errorf("runs: snapshot the seed: %w", err)
	}
	if within(w.dir, src) {
		return nil, fmt.Errorf("runs: seed %s: %w", src, ErrSeedOverlapsWorkspace)
	}
	if err := w.root.Mkdir(seedDir, 0o700); err != nil {
		return nil, fmt.Errorf("runs: snapshot the seed: %w", err)
	}
	dst, err := w.root.OpenRoot(seedDir)
	if err != nil {
		return nil, fmt.Errorf("runs: snapshot the seed: %w", err)
	}
	defer dst.Close()
	if err := copyTree(src, dst); err != nil {
		return nil, fmt.Errorf("runs: snapshot the seed: %w", err)
	}
	files, err := describeFiles(dst)
	if err != nil {
		return nil, fmt.Errorf("runs: snapshot the seed: %w", err)
	}
	return &fixtureSnapshot{dir: filepath.Join(w.dir, seedDir), source: src, files: files}, nil
}

// restore copies the snapshot into embedded.
func (s *fixtureSnapshot) restore(embedded *backend.Embedded) error {
	if err := embedded.Seed(s.dir); err != nil {
		return fmt.Errorf("runs: restore the seed snapshot of %s: %w", s.source, err)
	}
	return nil
}

// copyTree copies the directories and regular files under the host
// directory src into dst, with their permission bits and modification
// times.
func copyTree(src string, dst *os.Root) error {
	srcRoot, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer srcRoot.Close()

	// Directories are made writable and get their own mode and time once
	// their contents are in, as backend.Embedded.Seed does.
	var dirs []string
	err = fs.WalkDir(srcRoot.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		switch {
		case d.IsDir():
			dirs = append(dirs, name)
			err = dst.Mkdir(name, 0o700)
		case d.Type().IsRegular():
			err = copyFile(srcRoot, dst, name)
		default:
			err = backend.ErrUnsupportedFile
		}
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Join(src, filepath.FromSlash(name)), err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, dir := range slices.Backward(dirs) {
		if err := copyMetadata(srcRoot, dst, dir); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(srcRoot, dst *os.Root, name string) error {
	in, err := srcRoot.Open(name)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Close()); err != nil {
		return err
	}
	return copyMetadata(srcRoot, dst, name)
}

func copyMetadata(srcRoot, dst *os.Root, name string) error {
	info, err := srcRoot.Lstat(name)
	if err != nil {
		return err
	}
	if err := dst.Chmod(name, info.Mode().Perm()); err != nil {
		return err
	}
	return dst.Chtimes(name, info.ModTime(), info.ModTime())
}

// describeFiles describes every regular file under root, in lexical order.
func describeFiles(root *os.Root) ([]seedFile, error) {
	var files []seedFile
	err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		f := seedFile{path: name, modTime: info.ModTime().UTC().Format(time.RFC3339Nano), size: info.Size()}
		if f.sha256, err = hashFile(root, name); err != nil {
			return err
		}
		files = append(files, f)
		return nil
	})
	return files, err
}

func hashFile(root *os.Root, name string) (string, error) {
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// within reports whether the host path name is the directory dir or lies
// under it. It compares directories rather than spellings, so a relative
// path, a symlink or a difference in letter case on a case-insensitive
// volume, as macOS's is by default, hides no overlap.
func within(name, dir string) bool {
	target, err := os.Stat(dir)
	if err != nil {
		return false
	}
	name, err = filepath.Abs(name)
	if err != nil {
		return false
	}
	name, err = filepath.EvalSymlinks(name)
	if err != nil {
		return false
	}
	for {
		if info, err := os.Stat(name); err == nil && os.SameFile(info, target) {
			return true
		}
		parent := filepath.Dir(name)
		if parent == name {
			return false
		}
		name = parent
	}
}
