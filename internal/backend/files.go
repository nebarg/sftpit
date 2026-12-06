package backend

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"syscall"
	"time"
)

// ErrNotFile reports a path that names a directory, or nothing a client can
// see, where a file is wanted.
var ErrNotFile = errors.New("not a file")

// File describes a file or directory as a backend's clients see it.
type File struct {
	// Path is the file's clean absolute path.
	Path    string
	Dir     bool
	Size    int64
	Mode    fs.FileMode
	ModTime time.Time
}

// List describes the file or directory at name, a clean absolute path,
// among the files that root stores as a backend stores them, and, for a
// directory, everything beneath it, sorted by path. It leaves out anything
// but directories and regular files, such as a symlink put there by hand,
// and does not descend into one. A directory beneath name that cannot be read
// is listed without its contents. A name that root does not hold, including
// one beneath a file, fails with an error wrapping fs.ErrNotExist.
func List(root *os.Root, name string) ([]File, error) {
	var files []File
	start := rootName(name)
	err := fs.WalkDir(root.FS(), start, func(stored string, d fs.DirEntry, err error) error {
		// A directory that cannot be read reaches here a second time, after
		// it was listed, with the error.
		if err != nil && d != nil && d.IsDir() && stored != start && errors.Is(err, fs.ErrPermission) {
			return nil
		}
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		f := File{Path: path.Join("/", stored), Dir: d.IsDir(), Mode: info.Mode().Perm(), ModTime: info.ModTime()}
		if !f.Dir {
			f.Size = info.Size()
		}
		files = append(files, f)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("backend: list %s: %w", name, notExistBeneathFile(err))
	}
	return files, nil
}

// notExistBeneathFile returns err, which also wraps fs.ErrNotExist if it
// reports that a name goes through a file, since such a name holds nothing.
func notExistBeneathFile(err error) error {
	if errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %w", fs.ErrNotExist, err)
	}
	return err
}

// Open opens the regular file at name, a clean absolute path, among the
// files that root stores as a backend stores them, for reading. A name that
// root does not hold, including one beneath a file, fails with an error
// wrapping fs.ErrNotExist, and one that is not a regular file with
// ErrNotFile.
func Open(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(rootName(name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("backend: open %s: %w", name, notExistBeneathFile(err))
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = ErrNotFile
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("backend: open %s: %w", name, err)
	}
	return f, nil
}
