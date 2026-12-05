package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/testutil"
)

func TestParseListedUserReadsEachForm(t *testing.T) {
	tests := []struct {
		entry string
		want  listedUser
	}{
		{"foo", listedUser{name: "foo"}},
		{"foo:pass", listedUser{name: "foo", password: "pass"}},
		{"foo:", listedUser{name: "foo"}},
		{"foo::1001", listedUser{name: "foo", uid: new(1001)}},
		{"foo:pass:1001", listedUser{name: "foo", password: "pass", uid: new(1001)}},
		{"foo:pass:1001:100", listedUser{name: "foo", password: "pass", uid: new(1001), gid: new(100)}},
		{"foo:pass::100", listedUser{name: "foo", password: "pass", gid: new(100)}},
		{"foo:pass:0:0", listedUser{name: "foo", password: "pass", uid: new(0), gid: new(0)}},
		{"foo:pass:1001:100:upload", listedUser{name: "foo", password: "pass", uid: new(1001), gid: new(100), folders: []string{"/upload"}}},
		{"foo:pass:::upload,in/orders,", listedUser{name: "foo", password: "pass", folders: []string{"/upload", "/in/orders"}}},
		{"foo:pass:1001:100:../outside", listedUser{name: "foo", password: "pass", uid: new(1001), gid: new(100), folders: []string{"/outside"}}},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			got, err := parseListedUser(tt.entry)
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseListedUser = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

func TestParseListedUserSaysWhatIsWrongWithoutThePassword(t *testing.T) {
	const form = "a user is given as name:password, optionally followed by :uid:gid:folders"
	tests := []struct {
		name, entry, want string
	}{
		{"no name", ":s3cret", form},
		{"a name with a slash", "a/b:s3cret", `user "a/b": the name must be usable as a directory name under /home`},
		{"a name with a NUL", "a\x00b:s3cret", `user "a\x00b": the name must be usable as a directory name under /home`},
		{"a name of a dot", ".:s3cret", `user ".": the name must be usable as a directory name under /home`},
		{"a name of two dots", "..:s3cret", `user "..": the name must be usable as a directory name under /home`},
		{"an encrypted password", "foo:s3cret:e", "user foo: an encrypted password can't be checked; give the password itself"},
		{"an encrypted password with a uid", "foo:s3cret:e:1001", "user foo: an encrypted password can't be checked; give the password itself"},
		{"a uid that is not a number", "foo:s3cret:upload", `user foo: uid "upload" is not a number`},
		{"a gid that is not a number", "foo:s3cret:1001:staff", `user foo: gid "staff" is not a number`},
		{"a uid that is too large", "foo:s3cret:4294967296", `user foo: uid "4294967296" is too large`},
		{"a gid that is too large", "foo:s3cret:1001:4294967296", `user foo: gid "4294967296" is too large`},
		{"a field after the folders", "foo:s3cret:1001:100:upload:more", "user foo: there is nothing to give after the folders"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseListedUser(tt.entry)
			if err == nil || err.Error() != tt.want {
				t.Errorf("parseListedUser(%q) error = %v, want %q", tt.entry, err, tt.want)
			}
			if err != nil && strings.Contains(err.Error(), "s3cret") {
				t.Errorf("the error %q repeats the password", err)
			}
		})
	}
}

func TestLoadAddsListedUsersInTheOrderTheyAreRead(t *testing.T) {
	dir := t.TempDir()
	config := testutil.WriteFile(t, filepath.Join(dir, "sftpit.yaml"), "schema_version: 1\nusers:\n  - {name: configured, password_env: P, home: /configured}\n")
	file := testutil.WriteFile(t, filepath.Join(dir, "users.conf"), "# partners\n\nfiled:one:1001:100:filed-in\n")
	env := fakeEnv{"P": "password", "SFTP_USERS": "first:two second:three:::second-in,shared"}

	cfg, err := Load(Options{ConfigFile: config, UsersFile: file, Users: []string{"argued:four:1002"}, LookupEnv: env.lookup})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []sshfront.User{
		{Name: "configured", Password: "password", Home: "/configured"},
		{Name: "filed", Password: "one", Home: "/", Root: "/home/filed"},
		{Name: "argued", Password: "four", Home: "/", Root: "/home/argued"},
		{Name: "first", Password: "two", Home: "/", Root: "/home/first"},
		{Name: "second", Password: "three", Home: "/", Root: "/home/second"},
	}
	if !reflect.DeepEqual(cfg.Users, want) {
		t.Errorf("Users = %+v, want %+v", cfg.Users, want)
	}
	if want := []Folder{{Path: "/home/filed/filed-in"}, {Path: "/home/second/second-in"}, {Path: "/home/second/shared"}}; !reflect.DeepEqual(cfg.Folders, want) {
		t.Errorf("Folders = %v, want %v", cfg.Folders, want)
	}
	if cfg.DefaultCredentials {
		t.Error("DefaultCredentials is set though users were given")
	}
}

func TestLoadWithOnlyListedUsersHasNoTestUser(t *testing.T) {
	cfg, err := Load(Options{Users: []string{"foo:pass"}, UsersFile: filepath.Join(t.TempDir(), "missing.conf"), LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := []sshfront.User{{Name: "foo", Password: "pass", Home: "/", Root: "/home/foo"}}; !reflect.DeepEqual(cfg.Users, want) || cfg.DefaultCredentials {
		t.Errorf("Users = %+v, DefaultCredentials = %t; want only %+v", cfg.Users, cfg.DefaultCredentials, want)
	}
}

func TestLoadRejectsListedUsersItCannotUse(t *testing.T) {
	dir := t.TempDir()
	file := testutil.WriteFile(t, filepath.Join(dir, "users.conf"), "ok:pass\n:broken\n")
	tests := []struct {
		name string
		opts Options
		env  fakeEnv
		want string
	}{
		{"a bad entry in the variable", Options{}, fakeEnv{"SFTP_USERS": "foo:pass :bar"}, "SFTP_USERS: a user is given as name:password, optionally followed by :uid:gid:folders"},
		{"a bad line in the file", Options{UsersFile: file}, nil, file + ":2: a user is given as name:password, optionally followed by :uid:gid:folders"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.LookupEnv = tt.env.lookup
			if _, err := Load(tt.opts); err == nil || err.Error() != tt.want {
				t.Errorf("Load error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadKeepsTheFirstOfAUserGivenMoreThanOnce(t *testing.T) {
	config := testutil.WriteFile(t, filepath.Join(t.TempDir(), "sftpit.yaml"), "schema_version: 1\nusers:\n  - {name: configured, password_env: P, home: /configured}\n")
	env := fakeEnv{"P": "password", "SFTP_USERS": "foo:two:1002:100:second configured:three"}

	cfg, err := Load(Options{ConfigFile: config, Users: []string{"foo:one:1001:100:first"}, LookupEnv: env.lookup})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	wantUsers := []sshfront.User{
		{Name: "configured", Password: "password", Home: "/configured"},
		{Name: "foo", Password: "one", Home: "/", Root: "/home/foo"},
	}
	if !reflect.DeepEqual(cfg.Users, wantUsers) {
		t.Errorf("Users = %+v, want %+v", cfg.Users, wantUsers)
	}
	if want := []Folder{{Path: "/home/foo/first"}}; !reflect.DeepEqual(cfg.Folders, want) {
		t.Errorf("Folders = %v, want %v", cfg.Folders, want)
	}
	want := []string{
		"user foo is given more than once, so only the first is used",
		"user configured is given more than once, so only the first is used",
	}
	if !reflect.DeepEqual(cfg.Warnings, want) {
		t.Errorf("Warnings = %q, want %q", cfg.Warnings, want)
	}
}

func TestLoadGivesARepeatedUserNoUIDOfItsOwn(t *testing.T) {
	homes := t.TempDir()
	table := writeMountTable(t, filepath.Join(homes, "foo", "upload"))

	cfg, err := Load(Options{Users: []string{"foo:one", "foo:two", "bar:three"}, MountedHomeDir: homes, MountTable: table, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := map[string]backend.Owner{"foo": {UID: 1000, GID: 100}, "bar": {UID: 1001, GID: 100}}; !reflect.DeepEqual(cfg.Owners, want) {
		t.Errorf("Owners = %+v, want %+v", cfg.Owners, want)
	}
}

func TestLoadReadsTheLegacyUsersFileOnlyWithoutTheUsersFile(t *testing.T) {
	dir := t.TempDir()
	legacy := testutil.WriteFile(t, filepath.Join(dir, "sftp-users.conf"), "old:pass\n")
	file := filepath.Join(dir, "sftp", "users.conf")
	tests := []struct {
		name string
		file string
		want string
	}{
		{"no users file", "", "old"},
		{"a users file", "new:pass\n", "new"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.file != "" {
				testutil.WriteFile(t, file, tt.file)
				t.Cleanup(func() { os.Remove(file) })
			}
			cfg, err := Load(Options{UsersFile: file, LegacyUsersFile: legacy, LookupEnv: noEnv})
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if len(cfg.Users) != 1 || cfg.Users[0].Name != tt.want {
				t.Errorf("Users = %+v, want only %s", cfg.Users, tt.want)
			}
		})
	}
}

func TestWithListedGivesEachUserAHomeOfItsOwn(t *testing.T) {
	listed := []listedUser{
		{name: "foo", password: "one", folders: []string{"/upload", "/in/orders"}},
		{name: "bar", password: "two", folders: []string{"/upload", "/outside"}},
	}
	cfg := &Config{Users: []sshfront.User{{Name: "configured", Password: "p", Home: "/c"}}}
	if err := withListed(cfg, listed, "", "/home"); err != nil {
		t.Fatalf("withListed: %v", err)
	}
	wantUsers := []sshfront.User{
		{Name: "configured", Password: "p", Home: "/c"},
		{Name: "foo", Password: "one", Home: "/", Root: "/home/foo"},
		{Name: "bar", Password: "two", Home: "/", Root: "/home/bar"},
	}
	if !reflect.DeepEqual(cfg.Users, wantUsers) {
		t.Errorf("Users = %+v, want %+v", cfg.Users, wantUsers)
	}
	wantFolders := []Folder{{Path: "/home/foo/upload"}, {Path: "/home/foo/in/orders"}, {Path: "/home/bar/upload"}, {Path: "/home/bar/outside"}}
	if !reflect.DeepEqual(cfg.Folders, wantFolders) {
		t.Errorf("Folders = %v, want %v", cfg.Folders, wantFolders)
	}
}

func TestLoadGivesListedUsersTheKeysMountedForThem(t *testing.T) {
	homes := t.TempDir()
	first := writeMountedKeys(t, homes, "foo", "a.pub")
	second := writeMountedKeys(t, homes, "foo", "b.pub")
	third := writeMountedKeys(t, homes, "foo", "c.pub")
	opts := Options{Users: []string{"foo::1001"}, MountedHomeDir: homes, LookupEnv: noEnv}

	cfg, err := Load(opts)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []sshfront.User{{Name: "foo", AuthorizedKeys: []ssh.PublicKey{first[0], second[0], third[0]}, Home: "/", Root: "/home/foo"}}
	if !reflect.DeepEqual(cfg.Users, want) {
		t.Errorf("Users = %+v, want %+v", cfg.Users, want)
	}
}

func TestLoadReadsEveryKeyOfAMountedFile(t *testing.T) {
	homes := t.TempDir()
	file := filepath.Join(homes, "foo", ".ssh", "keys", "both.pub")
	one := writeAuthorizedKeys(t, file, "")
	other := writeAuthorizedKeys(t, filepath.Join(t.TempDir(), "other.pub"), "")
	testutil.WriteFile(t, file, string(ssh.MarshalAuthorizedKey(one))+string(ssh.MarshalAuthorizedKey(other)))

	cfg, err := Load(Options{Users: []string{"foo:"}, MountedHomeDir: homes, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := []ssh.PublicKey{one, other}; !reflect.DeepEqual(cfg.Users[0].AuthorizedKeys, want) {
		t.Errorf("AuthorizedKeys = %v, want %v", cfg.Users[0].AuthorizedKeys, want)
	}
}

func TestLoadReadsEveryMountedFileButHiddenOnes(t *testing.T) {
	homes := t.TempDir()
	keys := writeMountedKeys(t, homes, "foo", "authorized_keys", "id.pub")
	writeMountedKeys(t, homes, "foo", ".hidden.pub", filepath.Join("nested", "inner.pub"))

	cfg, err := Load(Options{Users: []string{"foo::1001"}, MountedHomeDir: homes, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(cfg.Users[0].AuthorizedKeys, keys) {
		t.Errorf("AuthorizedKeys = %v, want %v", cfg.Users[0].AuthorizedKeys, keys)
	}
	if cfg.Warnings != nil {
		t.Errorf("Warnings = %q, want none", cfg.Warnings)
	}
}

func TestLoadTakesAMissingKeysDirectoryAsNoKeys(t *testing.T) {
	cfg, err := Load(Options{Users: []string{"foo:pass"}, MountedHomeDir: t.TempDir(), LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := []sshfront.User{{Name: "foo", Password: "pass", Home: "/", Root: "/home/foo"}}; !reflect.DeepEqual(cfg.Users, want) {
		t.Errorf("Users = %+v, want %+v", cfg.Users, want)
	}
}

func TestLoadSkipsWhatIsNotAKeyInAMountedFile(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOxbLxUlPSDoUjFAHrnh+h4GuV/Xyr3pgQ7LyY2IHrtN"
	tests := []struct {
		name, content string
		keys          int
		want          string
	}{
		{"a private key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAsecret-material\n-----END OPENSSH PRIVATE KEY-----\n", 0, " holds no public key, so it is skipped"},
		{"a line that is not a key", key + "\nAAAAC3NzaC1lZDI1NTE5AAAAIsecret-material\n", 1, ":2 is not a public key, so it is skipped"},
		{"a key with options", `no-pty,environment="TOKEN=secret-material" ` + key + "\n", 1, ":1: the key's options no-pty, environment are not applied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			homes := t.TempDir()
			file := testutil.WriteFile(t, filepath.Join(homes, "foo", ".ssh", "keys", "mounted"), tt.content)
			cfg, err := Load(Options{Users: []string{"foo:pass"}, MountedHomeDir: homes, LookupEnv: noEnv})
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := len(cfg.Users[0].AuthorizedKeys); got != tt.keys {
				t.Errorf("%d keys, want %d", got, tt.keys)
			}
			if want := []string{"user foo: " + file + tt.want}; !reflect.DeepEqual(cfg.Warnings, want) {
				t.Errorf("Warnings = %q, want %q", cfg.Warnings, want)
			}
			if strings.Contains(strings.Join(cfg.Warnings, "\n"), "secret-material") {
				t.Errorf("the warnings %q repeat what the file holds", cfg.Warnings)
			}
		})
	}
}

func TestLoadTakesAnEmptyMountedFileAsNoKeys(t *testing.T) {
	homes := t.TempDir()
	testutil.WriteFile(t, filepath.Join(homes, "foo", ".ssh", "keys", "empty.pub"), "# none yet\n")

	cfg, err := Load(Options{Users: []string{"foo:pass"}, MountedHomeDir: homes, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Users[0].AuthorizedKeys != nil || cfg.Warnings != nil {
		t.Errorf("AuthorizedKeys = %v, Warnings = %q; want neither", cfg.Users[0].AuthorizedKeys, cfg.Warnings)
	}
}

func TestLoadTakesABareNameAsAUserWhoLogsInByKey(t *testing.T) {
	homes := t.TempDir()
	keys := writeMountedKeys(t, homes, "foo", "id.pub")

	cfg, err := Load(Options{MountedHomeDir: homes, LookupEnv: fakeEnv{"SFTP_USERS": "foo"}.lookup})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := []sshfront.User{{Name: "foo", AuthorizedKeys: keys, Home: "/", Root: "/home/foo"}}; !reflect.DeepEqual(cfg.Users, want) {
		t.Errorf("Users = %+v, want %+v", cfg.Users, want)
	}
}

func TestLoadRefusesAMountedKeyFileItCannotRead(t *testing.T) {
	homes := t.TempDir()
	file := filepath.Join(homes, "foo", ".ssh", "keys", "gone.pub")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(homes, "missing"), file); err != nil {
		t.Fatal(err)
	}
	_, err := Load(Options{Users: []string{"foo::1001"}, MountedHomeDir: homes, LookupEnv: noEnv})
	if want := "user foo: config: open " + file + ": no such file or directory"; err == nil || err.Error() != want {
		t.Errorf("Load error = %v, want %q", err, want)
	}
}

func TestLoadRefusesAListedUserWithNeitherPasswordNorKey(t *testing.T) {
	homes := t.TempDir()
	tests := []struct {
		name, home, want string
	}{
		{"no keys directory in use", "", "user foo: a password is required"},
		{"a keys directory in use", homes, "user foo: give a password, or mount a public key file in " + filepath.Join(homes, "foo", ".ssh", "keys")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(Options{Users: []string{"foo::1001"}, MountedHomeDir: tt.home, LookupEnv: noEnv})
			if err == nil || err.Error() != tt.want {
				t.Errorf("Load error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadKeepsThePasswordOfAListedUserWithKeys(t *testing.T) {
	homes := t.TempDir()
	keys := writeMountedKeys(t, homes, "foo", "id.pub")

	cfg, err := Load(Options{Users: []string{"foo:pass"}, MountedHomeDir: homes, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := []sshfront.User{{Name: "foo", Password: "pass", AuthorizedKeys: keys, Home: "/", Root: "/home/foo"}}; !reflect.DeepEqual(cfg.Users, want) {
		t.Errorf("Users = %+v, want %+v", cfg.Users, want)
	}
}

func TestLoadLeavesConfiguredUsersToTheirOwnKeys(t *testing.T) {
	homes := t.TempDir()
	writeMountedKeys(t, homes, "configured", "id.pub")
	config := testutil.WriteFile(t, filepath.Join(t.TempDir(), "sftpit.yaml"), "schema_version: 1\nusers:\n  - {name: configured, password_env: P}\n")

	cfg, err := Load(Options{ConfigFile: config, MountedHomeDir: homes, LookupEnv: fakeEnv{"P": "password"}.lookup})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := []sshfront.User{{Name: "configured", Password: "password", Home: "/"}}; !reflect.DeepEqual(cfg.Users, want) {
		t.Errorf("Users = %+v, want %+v", cfg.Users, want)
	}
}

func TestLoadServesTheHomesWhenAFolderIsMountedInOne(t *testing.T) {
	homes := t.TempDir()
	table := writeMountTable(t, filepath.Join(homes, "foo", "upload"))

	cfg, err := Load(Options{Users: []string{"foo:pass:::upload", "bar:pass:1005:1006:in/orders"}, MountedHomeDir: homes, MountTable: table, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.FilesDir != homes {
		t.Errorf("FilesDir = %q, want %q", cfg.FilesDir, homes)
	}
	wantUsers := []sshfront.User{
		{Name: "foo", Password: "pass", Home: "/", Root: "/foo"},
		{Name: "bar", Password: "pass", Home: "/", Root: "/bar"},
	}
	if !reflect.DeepEqual(cfg.Users, wantUsers) {
		t.Errorf("Users = %+v, want %+v", cfg.Users, wantUsers)
	}
	wantFolders := []Folder{
		{Path: "/foo/upload", Owner: &backend.Owner{UID: 1000, GID: 100}},
		{Path: "/bar/in/orders", Owner: &backend.Owner{UID: 1005, GID: 100}},
	}
	if !reflect.DeepEqual(cfg.Folders, wantFolders) {
		t.Errorf("Folders = %+v, want %+v", cfg.Folders, wantFolders)
	}
	if want := map[string]backend.Owner{"foo": {UID: 1000, GID: 100}, "bar": {UID: 1005, GID: 1006}}; !reflect.DeepEqual(cfg.Owners, want) {
		t.Errorf("Owners = %+v, want %+v", cfg.Owners, want)
	}
}

func TestLoadKeepsTheFilesTemporaryWhenOnlyKeysAreMounted(t *testing.T) {
	homes := t.TempDir()
	writeMountedKeys(t, homes, "foo", "id.pub")
	table := writeMountTable(t, filepath.Join(homes, "foo", ".ssh", "keys", "id.pub"))

	cfg, err := Load(Options{Users: []string{"foo:pass:::upload"}, MountedHomeDir: homes, MountTable: table, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.FilesDir != "" || cfg.Users[0].Root != "/home/foo" {
		t.Errorf("FilesDir = %q, Root = %q; want the homes in temporary files", cfg.FilesDir, cfg.Users[0].Root)
	}
	// As root, sftpit gives the user what they create, wherever the files are.
	want := backend.Owner{UID: 1000, GID: 100}
	if cfg.Owners["foo"] != want || cfg.Folders[0].Owner == nil || *cfg.Folders[0].Owner != want {
		t.Errorf("Owners = %v, Folders = %+v; want foo's files and folders given to %+v", cfg.Owners, cfg.Folders, want)
	}
}

func TestLoadServesTheFilesDirectoryRatherThanMountedHomes(t *testing.T) {
	homes, files := t.TempDir(), t.TempDir()
	table := writeMountTable(t, filepath.Join(homes, "foo", "upload"))

	cfg, err := Load(Options{Users: []string{"foo:pass:1001:100:upload"}, FilesDir: files, MountedHomeDir: homes, MountTable: table, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.FilesDir != files || cfg.Users[0].Root != "/home/foo" {
		t.Errorf("FilesDir = %q, Root = %q; want %s with the homes in /home", cfg.FilesDir, cfg.Users[0].Root, files)
	}
	if want := (backend.Owner{UID: 1001, GID: 100}); cfg.Owners["foo"] != want {
		t.Errorf("Owners = %v, want foo's files given to %+v", cfg.Owners, want)
	}
}

func TestExplainWritesTheFilesDirectoryOnlyWhenItIsSet(t *testing.T) {
	homes, files := t.TempDir(), t.TempDir()
	table := writeMountTable(t, filepath.Join(homes, "foo", "upload"))
	tests := []struct {
		name string
		opts Options
		want string
	}{
		{"set", Options{FilesDir: files, LookupEnv: noEnv}, "files_dir: " + files + "\n"},
		{"mounted homes", Options{Users: []string{"foo:pass"}, MountedHomeDir: homes, MountTable: table, LookupEnv: noEnv}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			explained, err := Explain(tt.opts)
			if err != nil {
				t.Fatalf("Explain: %v", err)
			}
			if got := string(explained); (tt.want == "") == strings.Contains(got, "files_dir") || !strings.Contains(got, tt.want) {
				t.Errorf("the explained configuration, wanting %q:\n%s", tt.want, got)
			}
		})
	}
}

func TestLoadRefusesASeedWhenTheHomesAreServed(t *testing.T) {
	homes := t.TempDir()
	table := writeMountTable(t, filepath.Join(homes, "foo", "upload"))

	_, err := Load(Options{Users: []string{"foo:pass"}, SeedDir: t.TempDir(), MountedHomeDir: homes, MountTable: table, LookupEnv: noEnv})
	if want := "seed_dir can't be used with folders mounted in " + homes + ", which is served as it is"; err == nil || err.Error() != want {
		t.Errorf("Load error = %v, want %q", err, want)
	}
}

func TestListedOwnersPicksUIDsAsUseraddDoes(t *testing.T) {
	listed := []listedUser{
		{name: "first"},
		{name: "given", uid: new(1010), gid: new(50)},
		{name: "next"},
		{name: "root", uid: new(0), gid: new(0)},
		{name: "system", uid: new(65000)},
		{name: "last"},
	}
	want := map[string]backend.Owner{
		"first":  {UID: 1000, GID: 100},
		"given":  {UID: 1010, GID: 50},
		"next":   {UID: 1011, GID: 100},
		"root":   {UID: 0, GID: 0},
		"system": {UID: 65000, GID: 100},
		"last":   {UID: 1012, GID: 100},
	}
	if got := listedOwners(listed); !reflect.DeepEqual(got, want) {
		t.Errorf("listedOwners = %+v, want %+v", got, want)
	}
}

// writeMountTable writes a mount table that lists the root and a mount at
// mountPoint.
func writeMountTable(t *testing.T, mountPoint string) string {
	t.Helper()
	return testutil.WriteFile(t, filepath.Join(t.TempDir(), "mountinfo"),
		"1 0 0:1 / / rw - overlay overlay rw\n2 1 0:2 /src "+mountPoint+" rw - ext4 /dev/vda1 rw\n")
}

func TestLoadWarnsThatOnlyRootGivesFilesToTheListedUsers(t *testing.T) {
	homes := t.TempDir()
	table := writeMountTable(t, filepath.Join(homes, "foo", "upload"))

	cfg, err := Load(Options{Users: []string{"foo:pass:1001:100:upload"}, MountedHomeDir: homes, MountTable: table, UID: 501, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Owners != nil || cfg.Folders[0].Owner != nil {
		t.Errorf("Owners = %v, Folders = %+v; want no owners", cfg.Owners, cfg.Folders)
	}
	if want := []string{"not running as root, so what clients create belongs to uid 501, not to each user's uid"}; !reflect.DeepEqual(cfg.Warnings, want) {
		t.Errorf("Warnings = %q, want %q", cfg.Warnings, want)
	}

	cfg, err = Load(Options{Users: []string{"foo:pass:1001:100:upload"}, MountedHomeDir: t.TempDir(), UID: 501, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load with temporary files: %v", err)
	}
	if cfg.Owners != nil || len(cfg.Warnings) != 1 {
		t.Errorf("with temporary files, Owners = %v and Warnings = %q; want no owners and the warning", cfg.Owners, cfg.Warnings)
	}
}

func TestLoadGivesNoOwnersOutsideAContainer(t *testing.T) {
	cfg, err := Load(Options{Users: []string{"foo:pass:1001:100:upload"}, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Owners != nil || cfg.Folders[0].Owner != nil || len(cfg.Warnings) != 0 {
		t.Errorf("Owners = %v, Folders = %+v, Warnings = %q; want neither owners nor warnings", cfg.Owners, cfg.Folders, cfg.Warnings)
	}
}
