package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nebarg/sftpit/internal/testutil"
)

func TestFilesDescribesTheFilesAgainstTheSeed(t *testing.T) {
	seed := t.TempDir()
	if err := os.Mkdir(filepath.Join(seed, "incoming"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"incoming/Orders.csv": "id\n", "kept.txt": "same", "rewritten.txt": "same"} {
		if err := os.WriteFile(filepath.Join(seed, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv, addr := startServer(t, Options{SeedDir: seed})
	c, _ := dialSFTP(t, addr)
	for name, content := range map[string]string{"/incoming/Orders.csv": "id,total\n", "/new.txt": "new", "/rewritten.txt": "same"} {
		f, err := c.Create(name)
		if err != nil {
			t.Fatalf("Create %s: %v", name, err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
		f.Close()
	}

	files, _, err := srv.Files("/", false)
	if err != nil {
		t.Fatalf("Files: %v", err)
	}
	got := map[string]string{}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Path)
		got[f.Path] = f.Seed
	}
	if want := []string{"/", "/incoming", "/incoming/Orders.csv", "/kept.txt", "/new.txt", "/rewritten.txt"}; !slices.Equal(paths, want) {
		t.Errorf("paths = %q, want %q", paths, want)
	}
	// Without hashes, a file rewritten with the same content has changed,
	// since its modification time has.
	want := map[string]string{"/": "", "/incoming": "", "/incoming/Orders.csv": "changed", "/kept.txt": "unchanged", "/new.txt": "", "/rewritten.txt": "changed"}
	if !maps.Equal(got, want) {
		t.Errorf("seed = %v, want %v", got, want)
	}

	files, _, err = srv.Files("/", true)
	if err != nil {
		t.Fatalf("Files with hashes: %v", err)
	}
	for _, f := range files {
		switch f.Path {
		case "/new.txt":
			if want := sha256.Sum256([]byte("new")); f.SHA256 != hex.EncodeToString(want[:]) {
				t.Errorf("%s: SHA-256 %s, want %x", f.Path, f.SHA256, want)
			}
		case "/rewritten.txt":
			if f.Seed != "unchanged" {
				t.Errorf("%s with hashes: %q, want unchanged, as its content is", f.Path, f.Seed)
			}
		case "/incoming":
			if f.SHA256 != "" {
				t.Errorf("a directory has SHA-256 %s", f.SHA256)
			}
		}
	}

	f, err := srv.OpenFile("/incoming/Orders.csv")
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	b, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(b) != "id,total\n" {
		t.Errorf("read %q, %v", b, err)
	}
	if _, err := srv.OpenFile("/incoming"); !errors.Is(err, ErrNotFile) {
		t.Errorf("OpenFile of a directory = %v, want ErrNotFile", err)
	}
	if _, err := srv.OpenFile("/missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("OpenFile of a missing file = %v, want fs.ErrNotExist", err)
	}
	if _, _, err := srv.Files("/missing", false); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Files of a missing path = %v, want fs.ErrNotExist", err)
	}
}

func TestFilesListTheSeedsFilesThatAreGone(t *testing.T) {
	seed := t.TempDir()
	for _, name := range []string{"in", "in-x", "out"} {
		if err := os.Mkdir(filepath.Join(seed, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"in/a.csv", "in/b.csv", "in-x/c.csv", "out/d.csv", "top.txt"} {
		if err := os.WriteFile(filepath.Join(seed, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv, addr := startServer(t, Options{SeedDir: seed})
	c, _ := dialSFTP(t, addr)
	for _, name := range []string{"/in/a.csv", "/in-x/c.csv", "/out/d.csv"} {
		if err := c.Remove(name); err != nil {
			t.Fatalf("Remove %s: %v", name, err)
		}
	}
	if err := c.RemoveDirectory("/out"); err != nil {
		t.Fatalf("RemoveDirectory: %v", err)
	}
	if err := c.Rename("/top.txt", "/moved.txt"); err != nil {
		t.Fatalf("Rename: %v", err)
	}

	for name, want := range map[string][]DeletedFile{
		"/":         {{"/in/a.csv", 8}, {"/in-x/c.csv", 10}, {"/out/d.csv", 9}, {"/top.txt", 7}},
		"/in":       {{"/in/a.csv", 8}},
		"/in/b.csv": nil,
	} {
		_, deleted, err := srv.Files(name, false)
		if err != nil {
			t.Fatalf("Files %s: %v", name, err)
		}
		if !slices.Equal(deleted, want) {
			t.Errorf("Files %s: deleted %v, want %v", name, deleted, want)
		}
	}
}

func TestFilesListNothingAsGoneWithoutASeed(t *testing.T) {
	srv := newServer(t, Options{})
	if _, deleted, err := srv.Files("/", false); err != nil || deleted != nil {
		t.Errorf("Files = %v, %v; want no deleted files", deleted, err)
	}
}

func TestFilesListNothingAsGoneBeneathAFileThatReplacedADirectory(t *testing.T) {
	seed := t.TempDir()
	if err := os.Mkdir(filepath.Join(seed, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, "d", "x.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, addr := startServer(t, Options{SeedDir: seed})
	c, _ := dialSFTP(t, addr)
	if err := c.Remove("/d/x.txt"); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveDirectory("/d"); err != nil {
		t.Fatal(err)
	}
	f, err := c.Create("/d")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	if _, deleted, err := srv.Files("/d", false); err != nil || deleted != nil {
		t.Errorf("Files of the file /d: deleted %v, %v; want none", deleted, err)
	}
	if _, deleted, err := srv.Files("/", false); err != nil || !slices.Equal(deleted, []DeletedFile{{"/d/x.txt", 1}}) {
		t.Errorf("Files of /: deleted %v, %v; want /d/x.txt", deleted, err)
	}
}

func TestFilesListAFileItCannotReadWithoutAHash(t *testing.T) {
	testutil.SkipIfRoot(t)
	seed := t.TempDir()
	for _, name := range []string{"locked.txt", "open.txt"} {
		if err := os.WriteFile(filepath.Join(seed, name), []byte("same"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv, addr := startServer(t, Options{SeedDir: seed})
	c, _ := dialSFTP(t, addr)
	if err := c.Chmod("/locked.txt", 0); err != nil {
		t.Fatal(err)
	}

	files, deleted, err := srv.Files("/", true)
	if err != nil {
		t.Fatalf("Files: %v", err)
	}
	got := map[string]File{}
	for _, f := range files {
		got[f.Path] = f
	}
	// With no hash to compare, the modification time and size decide, and
	// neither has changed.
	if f := got["/locked.txt"]; f.SHA256 != "" || f.Seed != "unchanged" {
		t.Errorf("/locked.txt = hash %q, seed %q; want no hash and unchanged", f.SHA256, f.Seed)
	}
	if f := got["/open.txt"]; len(f.SHA256) != 64 || f.Seed != "unchanged" {
		t.Errorf("/open.txt = hash %q, seed %q; want a hash and unchanged", f.SHA256, f.Seed)
	}
	if len(deleted) != 0 {
		t.Errorf("deleted = %v, want none", deleted)
	}
}

func TestFilesTakeANameBeneathAFileAsMissing(t *testing.T) {
	srv, addr := startServer(t, Options{})
	c, _ := dialSFTP(t, addr)
	f, err := c.Create("/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, _, err := srv.Files("/file.txt/sub", false); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Files beneath a file = %v, want an error wrapping fs.ErrNotExist", err)
	}
	if _, err := srv.OpenFile("/file.txt/sub"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("OpenFile beneath a file = %v, want an error wrapping fs.ErrNotExist", err)
	}
}

func TestFilesDoNotListAsGoneWhatAnUnreadableDirectoryHolds(t *testing.T) {
	testutil.SkipIfRoot(t)
	seed := t.TempDir()
	if err := os.Mkdir(filepath.Join(seed, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, "a", "x.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, addr := startServer(t, Options{SeedDir: seed})
	c, _ := dialSFTP(t, addr)
	if err := c.Chmod("/a", 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(srv.files, "a"), 0o700) })

	files, deleted, err := srv.Files("/", false)
	if err != nil {
		t.Fatalf("Files: %v", err)
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	if want := []string{"/", "/a"}; !slices.Equal(paths, want) {
		t.Errorf("paths = %q, want %q", paths, want)
	}
	if len(deleted) != 0 {
		t.Errorf("deleted = %v, want none, since /a/x.txt may be there", deleted)
	}
}
