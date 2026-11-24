package config

import (
	"path/filepath"
	"testing"

	"github.com/nebarg/sftpit/internal/testutil"
)

func TestMountedWithinFindsAFolderMountedInAHome(t *testing.T) {
	tests := []struct {
		name, mountPoint string
		want             bool
	}{
		{"a folder in a home", "/home/foo/upload", true},
		{"a home", "/home/foo", true},
		{"every home", "/home", true},
		{"a name with a space", `/home/foo/new\040orders`, true},
		{"login keys", "/home/foo/.ssh/keys", false},
		{"a login key file", "/home/foo/.ssh/keys/id.pub", false},
		{"a home's .ssh", "/home/foo/.ssh", false},
		{"a folder named .ssh in a home's folder", "/home/foo/upload/.ssh", true},
		{"elsewhere", "/etc/ssh", false},
		{"a sibling with the same prefix", "/homework", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := testutil.WriteFile(t, filepath.Join(t.TempDir(), "mountinfo"),
				"1 0 0:1 / / rw - overlay overlay rw\n"+
					"2 1 0:2 /src "+tt.mountPoint+" rw,relatime - ext4 /dev/vda1 rw\n")
			got, err := mountedWithin(table, "/home")
			if err != nil || got != tt.want {
				t.Errorf("mountedWithin = %t, %v; want %t", got, err, tt.want)
			}
		})
	}
}

func TestMountedWithinTakesAMissingTableAsNoMounts(t *testing.T) {
	got, err := mountedWithin(filepath.Join(t.TempDir(), "mountinfo"), "/home")
	if err != nil || got {
		t.Errorf("mountedWithin = %t, %v; want false", got, err)
	}
}

func TestMountedWithinRefusesATableItCannotRead(t *testing.T) {
	table := testutil.WriteFile(t, filepath.Join(t.TempDir(), "mountinfo"), "1 0 0:1 / / rw - overlay overlay rw\nbroken line\n")
	_, err := mountedWithin(table, "/home")
	if want := "config: " + table + ":2: not a line of a mount table"; err == nil || err.Error() != want {
		t.Errorf("mountedWithin error = %v, want %q", err, want)
	}
}

func TestUnescapeMountPathRestoresEscapedCharacters(t *testing.T) {
	tests := map[string]string{
		`/home/foo/a\040b`: "/home/foo/a b",
		`/a\011b\012c`:     "/a\tb\nc",
		`/a\134b`:          `/a\b`,
		`/a\04`:            `/a\04`,
		`/a\x41`:           `/a\x41`,
	}
	for in, want := range tests {
		if got := unescapeMountPath(in); got != want {
			t.Errorf("unescapeMountPath(%q) = %q, want %q", in, got, want)
		}
	}
}
