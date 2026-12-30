package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/testutil"
)

func TestSnapshotSeedKeepsWhatEachResetRestores(t *testing.T) {
	stamp := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	seed := t.TempDir()
	makeSeed(t, seed, map[string]string{"outgoing/orders.csv": "id,total\n", "Notes.TXT": "notes", "empty/": ""})
	testutil.SetMetadata(t, filepath.Join(seed, "outgoing", "orders.csv"), 0o640, stamp)
	testutil.SetMetadata(t, filepath.Join(seed, "outgoing"), 0o555, stamp.Add(time.Hour))
	w := tempWorkspace(t)

	s, err := w.snapshotSeed(seed)
	if err != nil {
		t.Fatalf("SnapshotSeed: %v", err)
	}
	sum := sha256.Sum256([]byte("id,total\n"))
	want := []seedFile{
		{path: "Notes.TXT", modTime: s.files[0].modTime, size: 5, sha256: s.files[0].sha256},
		{path: "outgoing/orders.csv", modTime: "2026-03-04T05:06:07Z", size: 9, sha256: hex.EncodeToString(sum[:])},
	}
	if s.source != seed || !slices.Equal(s.files, want) {
		t.Errorf("the snapshot of %s describes %+v, want the seed %s with %+v", s.source, s.files, seed, want)
	}

	// Later changes to the seed do not reach the snapshot.
	if err := os.Chmod(filepath.Join(seed, "outgoing"), 0o755); err != nil {
		t.Fatal(err)
	}
	makeSeed(t, seed, map[string]string{"outgoing/orders.csv": "changed", "outgoing/new.csv": "new"})
	files := restore(t, s)
	for name, want := range map[string]string{"outgoing/orders.csv": "id,total\n", "Notes.TXT": "notes"} {
		if b, err := os.ReadFile(filepath.Join(files, name)); err != nil || string(b) != want {
			t.Errorf("the restored %s holds %q (%v), want %q", name, b, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(files, "outgoing", "new.csv")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("restored a file added to the seed after the snapshot (%v)", err)
	}
	if info, err := os.Stat(filepath.Join(files, "outgoing")); err != nil || info.Mode().Perm() != 0o555 || !info.ModTime().Equal(stamp.Add(time.Hour)) {
		t.Errorf("the restored outgoing directory is %v (%v), want the snapshot's mode and time", info, err)
	}
	if info, err := os.Stat(filepath.Join(files, "empty")); err != nil || !info.IsDir() {
		t.Errorf("the empty directory was not restored (%v)", err)
	}
}

func TestSnapshotSeedRefusesLinks(t *testing.T) {
	seed := t.TempDir()
	makeSeed(t, seed, map[string]string{"orders.csv": "data"})
	if err := os.Symlink("orders.csv", filepath.Join(seed, "link.csv")); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	_, err := tempWorkspace(t).snapshotSeed(seed)
	if !errors.Is(err, backend.ErrUnsupportedFile) || !strings.Contains(err.Error(), filepath.Join(seed, "link.csv")) {
		t.Errorf("SnapshotSeed = %v, want ErrUnsupportedFile naming the link", err)
	}
}

// makeSeed writes files, by slash-separated name, under dir. A name ending
// in a slash is a directory.
func makeSeed(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		testutil.WriteFile(t, full, content)
	}
	// Let TempDir's cleanup empty directories made read-only.
	t.Cleanup(func() {
		err := filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				err = os.Chmod(name, 0o755)
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
	})
}

// tempWorkspace returns a temporary workspace, which the test's cleanup
// closes and deletes.
func tempWorkspace(t *testing.T) *Workspace {
	t.Helper()
	w, err := NewWorkspace()
	if err != nil {
		t.Fatalf("NewWorkspace: %v", err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return w
}

// newBackend returns a backend over files of a new directory, and the
// directory, whose subdirectories the test's cleanup makes writable so
// that it can delete them.
func newBackend(t *testing.T) (*backend.Embedded, string) {
	t.Helper()
	files := t.TempDir()
	t.Cleanup(func() {
		err := filepath.WalkDir(files, func(name string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				err = os.Chmod(name, 0o700)
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
	})
	root, err := os.OpenRoot(files)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	embedded, err := backend.New(root, backend.Options{Limits: backend.Limits{MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 20, MaxFiles: 100, MaxOpenFiles: 10}})
	if err != nil {
		t.Fatalf("backend.New: %v", err)
	}
	return embedded, files
}

// restore restores s into files of a new directory, and returns the
// directory.
func restore(t *testing.T, s *fixtureSnapshot) string {
	t.Helper()
	embedded, files := newBackend(t)
	if err := s.restore(embedded); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	return files
}

// listTree lists the slash-separated names of everything under dir.
func listTree(t *testing.T, dir string) []string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(dir, func(name string, _ fs.DirEntry, err error) error {
		if err != nil || name == dir {
			return err
		}
		rel, err := filepath.Rel(dir, name)
		names = append(names, filepath.ToSlash(rel))
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return names
}

// TestSnapshotSeedRefusesASeedThatOverlapsTheWorkspace checks seeds that
// hold the workspace, which a snapshot would copy into itself.
func TestSnapshotSeedRefusesASeedThatOverlapsTheWorkspace(t *testing.T) {
	w := tempWorkspace(t)
	for _, src := range []string{filepath.Dir(w.Dir()), w.Dir()} {
		if _, err := w.snapshotSeed(src); !errors.Is(err, ErrSeedOverlapsWorkspace) {
			t.Errorf("snapshotSeed(%s) = %v, want ErrSeedOverlapsWorkspace", src, err)
		}
	}
}

func TestWithinComparesDirectoriesRatherThanSpellings(t *testing.T) {
	parent := t.TempDir()
	seed := filepath.Join(parent, "seed")
	inside := filepath.Join(seed, "ws")
	if err := os.MkdirAll(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(parent, "other"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(parent)

	type check struct {
		name, dir string
		want      bool
	}
	tests := []check{
		{inside, seed, true},
		{seed, seed, true},
		{filepath.Join("seed", "ws"), seed, true},
		{inside, "seed", true},
		{link, seed, true},
		{parent, seed, false},
		{filepath.Join(parent, "other"), seed, false},
		{"other", "seed", false},
	}
	// Only a case-insensitive volume, as macOS's is by default, has SEED.
	if upper := filepath.Join(parent, "SEED"); fileExists(upper) {
		tests = append(tests, check{inside, upper, true}, check{filepath.Join(upper, "ws"), seed, true})
	}
	for _, tt := range tests {
		if got := within(tt.name, tt.dir); got != tt.want {
			t.Errorf("within(%s, %s) = %v, want %v", tt.name, tt.dir, got, tt.want)
		}
	}
}

func fileExists(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}
