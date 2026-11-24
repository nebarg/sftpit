package backend_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/testutil"
)

func TestASessionGivesWhatItCreatesToItsOwner(t *testing.T) {
	dir, e := newBackend(t)
	owner := otherOwner(t)
	c := newOwnedClient(t, e, &owner)

	f, err := c.Create("/created.csv")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	f.Close()
	if err := c.Mkdir("/made"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	for _, name := range []string{"created.csv", "made"} {
		if got := ownerOfFile(t, filepath.Join(dir, name)); got != owner {
			t.Errorf("%s is owned by %+v, want %+v", name, got, owner)
		}
	}
}

func TestASessionLeavesTheOwnerOfAFileItWritesAlone(t *testing.T) {
	dir, e := newBackend(t)
	existing := filepath.Join(dir, "existing.csv")
	if err := os.WriteFile(existing, []byte("before"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := ownerOfFile(t, existing)
	owner := otherOwner(t)
	c := newOwnedClient(t, e, &owner)

	f, err := c.Create("/existing.csv")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := f.Write([]byte("after")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	f.Close()
	if got := ownerOfFile(t, existing); got != before {
		t.Errorf("existing.csv is owned by %+v, want %+v as before", got, before)
	}
}

func TestMkdirAllGivesOnlyTheMissingDirectoryToTheOwner(t *testing.T) {
	dir, e := newBackend(t)
	if err := os.Mkdir(filepath.Join(dir, "kept"), 0o755); err != nil {
		t.Fatal(err)
	}
	mine := ownerOfFile(t, filepath.Join(dir, "kept"))
	owner := otherOwner(t)

	if err := e.MkdirAll("/in/orders", &owner); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := e.MkdirAll("/kept", &owner); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	for name, want := range map[string]backend.Owner{"in/orders": owner, "in": mine, "kept": mine} {
		if got := ownerOfFile(t, filepath.Join(dir, name)); got != want {
			t.Errorf("%s is owned by %+v, want %+v", name, got, want)
		}
	}
}

// otherOwner returns an owner that files the test creates do not get
// unless they are given it.
func otherOwner(t *testing.T) backend.Owner {
	t.Helper()
	uid, gid := testutil.OtherOwner(t)
	return backend.Owner{UID: uid, GID: gid}
}

func ownerOfFile(t *testing.T, name string) backend.Owner {
	t.Helper()
	uid, gid := testutil.OwnerOf(t, name)
	return backend.Owner{UID: uid, GID: gid}
}
