package backend_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nebarg/sftpit/internal/backend"
)

// resolving is what a session that Embedded.Open returns offers the proxy
// to resolve paths with.
type resolving interface {
	Within(name string, follow bool, dir string) bool
	Holds(name, dir string) bool
}

// openResolving opens a session confined to confined, or to nothing if it
// is "", and returns it as a resolving session.
func openResolving(t *testing.T, e *backend.Embedded, confined string) resolving {
	t.Helper()
	conn := e.Open("/", confined, nil)
	t.Cleanup(func() { conn.Close() })
	r, ok := conn.(resolving)
	if !ok {
		t.Fatalf("the session %T does not resolve paths", conn)
	}
	return r
}

// symlinks puts each symlink of links, by name, in dir, skipping the test
// where symlinks cannot be made.
func symlinks(t *testing.T, dir string, links map[string]string) {
	t.Helper()
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skipf("cannot create a symlink here: %v", err)
		}
	}
}

func TestSessionResolvesPathsThroughSymlinks(t *testing.T) {
	dir, e := newBackend(t)
	writeTree(t, dir, map[string]string{"reference/rates.csv": "rates", "reference/sub/": "", "out/": ""})
	symlinks(t, dir, map[string]string{
		"out/to-ref":   "../reference",
		"out/to-sub":   "../reference/sub",
		"out/to-rates": "../reference/rates.csv",
		"out/chain":    "to-rates",
		"out/outside":  "/",
	})
	r := openResolving(t, e, "")

	for _, tt := range []struct {
		name   string
		follow bool
		want   bool
	}{
		{"/reference", false, true},
		{"/reference/rates.csv", false, true},
		{"/reference/new.txt", false, true},
		{"/out/new.txt", false, false},
		{"/out/to-ref/new.txt", false, true},
		{"/out/to-sub/new.txt", false, true},
		{"/out/to-sub/deeper/new.txt", false, false}, // no such folder
		{"/out/to-rates", true, true},
		{"/out/to-rates", false, false},
		{"/out/chain", true, true},
		{"/out/to-ref", true, true},
		{"/out/to-ref", false, false},
		{"/out/outside/reference/new.txt", false, false},
		{"/missing/new.txt", false, false},
	} {
		if got := r.Within(tt.name, tt.follow, "/reference"); got != tt.want {
			t.Errorf("Within(%s, follow %v, /reference) = %v, want %v", tt.name, tt.follow, got, tt.want)
		}
	}
	if r.Within("/reference/new.txt", false, "/missing") {
		t.Error("Within a missing directory = true, want false")
	}

	for _, tt := range []struct {
		name string
		want bool
	}{
		{"/reference", true},
		{"/reference/sub", true},
		{"/", true},
		{"/out", false},
		{"/out/to-ref", false},
		{"/out/to-sub", false},
		{"/missing", false},
	} {
		if got := r.Holds(tt.name, "/reference/sub"); got != tt.want {
			t.Errorf("Holds(%s, /reference/sub) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestSessionResolvesOtherSpellingsAsTheFileSystemDoes(t *testing.T) {
	dir, e := newBackend(t)
	writeTree(t, dir, map[string]string{"reference/rates.csv": "rates"})
	r := openResolving(t, e, "")
	_, err := os.Stat(filepath.Join(dir, "REFERENCE"))
	ignoresCase := err == nil

	if got := r.Within("/REFERENCE/new.txt", false, "/reference"); got != ignoresCase {
		t.Errorf("Within(/REFERENCE/new.txt, /reference) = %v, want %v on a volume that ignores case: %v", got, ignoresCase, ignoresCase)
	}
	if got := r.Holds("/Reference", "/reference"); got != ignoresCase {
		t.Errorf("Holds(/Reference, /reference) = %v, want %v on a volume that ignores case: %v", got, ignoresCase, ignoresCase)
	}
}

func TestConfinedSessionResolvesPathsInItsOwnView(t *testing.T) {
	dir, e := newConfinedBackend(t, backend.Options{Limits: roomy})
	writeTree(t, dir, map[string]string{"home/foo/reference/": ""})
	symlinks(t, filepath.Join(dir, "home", "foo"), map[string]string{
		"upload/to-ref": "../reference",
		"upload/to-bar": "../../bar",
	})
	r := openResolving(t, e, "/home/foo")

	if !r.Within("/upload/to-ref/new.txt", false, "/reference") {
		t.Error("Within(/upload/to-ref/new.txt, /reference) = false, want true")
	}
	if r.Within("/upload/to-bar/new.txt", false, "/upload") {
		t.Error("Within followed a symlink out of the session's directory")
	}
	if r.Within("/reference/new.txt", false, "/home/foo/reference") {
		t.Error("Within took a path outside the session's view")
	}
}

func TestSessionConfinedToAMissingDirectoryResolvesNothing(t *testing.T) {
	_, e := newConfinedBackend(t, backend.Options{Limits: roomy})
	conn := e.Open("/", "/home/gone", nil)
	r, ok := conn.(resolving)
	if !ok {
		t.Fatalf("the session %T does not resolve paths", conn)
	}
	if r.Within("/a", false, "/") || r.Holds("/", "/a") {
		t.Error("a session confined to a missing directory resolved a path")
	}
	if err := conn.Close(); err == nil {
		t.Fatal("a session confined to a missing directory ended without an error")
	}
}
