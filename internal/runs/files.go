package runs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/nebarg/sftpit/internal/backend"
)

// ErrNotFile reports a path that names a directory, or nothing a client can
// see, where a file is wanted.
var ErrNotFile = backend.ErrNotFile

// File describes a file or directory of a run, as its clients see it.
type File struct {
	backend.File

	// SHA256 is a file's hash, if it was asked for.
	SHA256 string

	// Seed is "unchanged" or "changed" for a file that the seed holds at
	// the same path, and "" otherwise. A file has changed if its size
	// differs from the seed's, or its hash if it has one, or else its
	// modification time.
	Seed string
}

// DeletedFile is a file of the seed that is no longer at its path.
type DeletedFile struct {
	Path string
	Size int64
}

// Files describes the file or directory name, a clean absolute path, of
// the current run, and everything beneath a directory, sorted by path, with
// each file's SHA-256 if hash is set. A file that is removed while it is
// listed is left out, and one that cannot be read is listed without a hash.
// It also returns the seed's files beneath name that are gone, sorted by
// path. A name the run does not hold fails with an error wrapping
// fs.ErrNotExist, and any name with ErrNoFiles if sessions pass through to
// Options.Upstream.
func (m *Manager) Files(name string, hash bool) ([]File, []DeletedFile, error) {
	root, err := m.openFiles()
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	listed, err := backend.List(root, name)
	if err != nil {
		return nil, nil, fmt.Errorf("runs: %w", err)
	}
	var files []File
	present := make(map[string]bool, len(listed))
	seeded := m.seeded()
	for _, f := range listed {
		file := File{File: f}
		if hash && !f.Dir {
			switch file.SHA256, err = hashOf(root, f.Path); {
			case errors.Is(err, fs.ErrNotExist):
				continue
			case errors.Is(err, fs.ErrPermission):
			case err != nil:
				return nil, nil, err
			}
		}
		present[f.Path] = true
		if e, ok := seeded[f.Path]; ok && !f.Dir {
			file.Seed = "unchanged"
			if e.size != f.Size || (file.SHA256 != "" && e.sha256 != file.SHA256) || (file.SHA256 == "" && e.modTime != f.ModTime.UTC().Format(time.RFC3339Nano)) {
				file.Seed = "changed"
			}
		}
		files = append(files, file)
	}
	return files, m.deleted(root, name, len(listed) > 0 && listed[0].Dir, present), nil
}

// deleted returns the seed's files beneath name that are gone, or none if
// name is not a directory. A seed file is gone if it is not in present and
// root has nothing at its path, not even beneath a file: one that cannot be
// looked up, such as in a directory that cannot be read, is not known to be
// gone.
func (m *Manager) deleted(root *os.Root, name string, isDir bool, present map[string]bool) []DeletedFile {
	if m.fixtures == nil || !isDir {
		return nil
	}
	var gone []DeletedFile
	for _, f := range m.fixtures.files {
		p := "/" + f.path
		if present[p] || (name != "/" && !strings.HasPrefix(p, name+"/")) {
			continue
		}
		if _, err := root.Lstat(f.path); errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			gone = append(gone, DeletedFile{Path: p, Size: f.size})
		}
	}
	return gone
}

// OpenFile opens the regular file name, a clean absolute path, of the
// current run for reading. A name that the run holds but that is not a
// regular file fails with ErrNotFile, and any name with ErrNoFiles if
// sessions pass through to Options.Upstream.
func (m *Manager) OpenFile(name string) (*os.File, error) {
	root, err := m.openFiles()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := backend.Open(root, name)
	if err != nil {
		return nil, fmt.Errorf("runs: %w", err)
	}
	return f, nil
}

// openFiles opens the directory of the current run's files. It opens its
// own root, rather than sharing the run's, which a reset closes. It fails
// with ErrNoFiles if sessions pass through to Options.Upstream.
func (m *Manager) openFiles() (*os.Root, error) {
	if m.files == "" {
		return nil, ErrNoFiles
	}
	root, err := os.OpenRoot(m.files)
	if err != nil {
		return nil, fmt.Errorf("runs: open run files: %w", err)
	}
	return root, nil
}

// seeded returns the files of the seed snapshot by path, or nil if the runs
// start without a seed.
func (m *Manager) seeded() map[string]seedFile {
	if m.fixtures == nil {
		return nil
	}
	files := make(map[string]seedFile, len(m.fixtures.files))
	for _, f := range m.fixtures.files {
		files["/"+f.path] = f
	}
	return files
}

// hashOf returns the SHA-256 of the file name, a clean absolute path, among
// the files that root stores as the backend stores them.
func hashOf(root *os.Root, name string) (string, error) {
	f, err := backend.Open(root, name)
	if err != nil {
		return "", fmt.Errorf("runs: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("runs: hash %s: %w", name, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
