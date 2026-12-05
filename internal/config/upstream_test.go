package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/testutil"
)

// writeKey writes a new private key without a passphrase to name, and
// returns its public key.
func writeKey(t *testing.T, name string) ssh.PublicKey {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, name, string(pem.EncodeToMemory(block)))
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return public
}

// testFingerprint is a SHA256 fingerprint of a key.
var testFingerprint = "SHA256:" + strings.Repeat("A", 43)

func TestUpstreamIsReadFromTheFile(t *testing.T) {
	dir := t.TempDir()
	config := testutil.WriteFile(t, filepath.Join(dir, "sftpit.yaml"), `schema_version: 1
upstream:
  address: staging.example.com
  user: deploy
  password_env: STAGING_PASSWORD
  host_key: `+testFingerprint+`
`)
	cfg, err := Load(Options{ConfigFile: config, LookupEnv: fakeEnv{"STAGING_PASSWORD": "secret"}.lookup})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := &Upstream{Address: "staging.example.com:22", User: "deploy", PasswordEnv: "STAGING_PASSWORD", Password: "secret", HostKey: testFingerprint}
	if !reflect.DeepEqual(cfg.Upstream, want) {
		t.Errorf("Upstream is %+v, want %+v", cfg.Upstream, want)
	}
}

func TestUpstreamFlagsReplaceTheFilesSettings(t *testing.T) {
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "known_hosts"), "")
	key := filepath.Join(dir, "deploy_key")
	public := writeKey(t, key)
	config := testutil.WriteFile(t, filepath.Join(dir, "sftpit.yaml"), `schema_version: 1
upstream: {address: "staging.example.com:2222", user: deploy, password_env: STAGING_PASSWORD, known_hosts: known_hosts}
`)
	cfg, err := Load(Options{ConfigFile: config, Upstream: "other.example.com:22", UpstreamUser: "ci", UpstreamKey: key, UpstreamHostKey: testFingerprint, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	up := cfg.Upstream
	if up.Address != "other.example.com:22" || up.User != "ci" || up.KeyFile != key || up.PasswordEnv != "" || up.HostKey != testFingerprint || up.KnownHosts != "" {
		t.Errorf("Upstream is %+v, want the flags' address, user, key and host key in place of the file's", up)
	}
	if up.Key == nil || string(up.Key.PublicKey().Marshal()) != string(public.Marshal()) {
		t.Error("the key was not read")
	}
}

func TestUpstreamFromFlagsTakesItsPasswordFromTheEnvironment(t *testing.T) {
	cfg, err := Load(Options{Upstream: "staging.example.com", UpstreamUser: "deploy", LookupEnv: fakeEnv{DefaultUpstreamPasswordEnv: "secret"}.lookup})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if up := cfg.Upstream; up.Address != "staging.example.com:22" || up.PasswordEnv != DefaultUpstreamPasswordEnv || up.Password != "secret" {
		t.Errorf("Upstream is %+v, want staging.example.com:22 with the password from %s", up, DefaultUpstreamPasswordEnv)
	}

	_, err = Load(Options{Upstream: "staging.example.com", UpstreamUser: "deploy", LookupEnv: noEnv})
	if err == nil || !strings.Contains(err.Error(), DefaultUpstreamPasswordEnv) || !strings.Contains(err.Error(), "with a key") {
		t.Errorf("Load without the password returned %v, want an error that names %s and the key", err, DefaultUpstreamPasswordEnv)
	}
}

func TestUpstreamKeepsUsersOutOfHomesOfTheirOwn(t *testing.T) {
	cfg, err := Load(Options{Upstream: "staging.example.com", UpstreamUser: "deploy", Users: []string{"foo:pass:1001:100"}, LookupEnv: fakeEnv{DefaultUpstreamPasswordEnv: "secret"}.lookup})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if u := cfg.Users[0]; u.Home != "/" || u.Root != "" {
		t.Errorf("user foo has home %q and root %q, want / and none", u.Home, u.Root)
	}
}

func TestUpstreamRefusesSettingsForFilesOfSftpitsOwn(t *testing.T) {
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "seed", "file"), "")
	if err := os.Mkdir(filepath.Join(dir, "files"), 0o755); err != nil {
		t.Fatal(err)
	}
	homes := t.TempDir()
	table := writeMountTable(t, filepath.Join(homes, "foo", "upload"))
	env := fakeEnv{"P": "secret", DefaultUpstreamPasswordEnv: "secret"}.lookup

	for _, tc := range []struct {
		name, file string
		opts       Options
		want       string
	}{
		{name: "seed", file: "storage: {seed_dir: seed}", want: "seed_dir can't be used with upstream"},
		{name: "files", opts: Options{FilesDir: filepath.Join(dir, "files")}, want: "files_dir can't be used with upstream"},
		{name: "limits", file: "storage: {max_files: 5}", want: "storage limits can't be used with upstream"},
		{name: "read-only", file: "policy: {read_only: [{path_prefix: /reference}]}", want: "policy.read_only can't be used with upstream"},
		{name: "home", file: "users: [{name: test, password_env: P, home: /test}]", want: "home can't be used with upstream"},
		{name: "folders", opts: Options{Users: []string{"foo:pass:::upload"}}, want: "folders can't be used with upstream"},
		{name: "mounted folders", opts: Options{Users: []string{"foo:pass"}, MountedHomeDir: homes, MountTable: table}, want: "mounted in " + homes + " can't be used with upstream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			opts.ConfigFile = testutil.WriteFile(t, filepath.Join(dir, tc.name+".yaml"), "schema_version: 1\nupstream: {address: staging.example.com, user: deploy}\n"+tc.file+"\n")
			opts.LookupEnv = env
			if _, err := Load(opts); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load returned %v, want an error that says %q", err, tc.want)
			}
		})
	}
}

func TestUpstreamSettingsAreChecked(t *testing.T) {
	dir := t.TempDir()
	env := fakeEnv{DefaultUpstreamPasswordEnv: "secret"}.lookup
	for _, tc := range []struct {
		name, upstream string
		opts           Options
		want           string
	}{
		{name: "no address", upstream: "{user: deploy}", want: "address is required"},
		{name: "bad address", upstream: "{address: 'staging:22:22', user: deploy}", want: "is not a host or a host and port"},
		{name: "no user", upstream: "{address: staging.example.com}", want: "user is required"},
		{name: "key and password", upstream: "{address: staging.example.com, user: deploy, key: k, password_env: P}", want: "key or password_env, not both"},
		{name: "missing key", upstream: "{address: staging.example.com, user: deploy, key: missing}", want: "missing"},
		{name: "bad password_env", upstream: "{address: staging.example.com, user: deploy, password_env: 1P}", want: "not a valid environment variable name"},
		{name: "host key and known_hosts", upstream: "{address: staging.example.com, user: deploy, host_key: " + testFingerprint + ", known_hosts: kh}", want: "host_key or known_hosts, not both"},
		{name: "bad host key", upstream: "{address: staging.example.com, user: deploy, host_key: 'MD5:aa:bb'}", want: "not a SHA256 fingerprint"},
		{name: "missing known_hosts", upstream: "{address: staging.example.com, user: deploy, known_hosts: missing}", want: "known_hosts"},
		{name: "bad host key flag", upstream: "{address: staging.example.com, user: deploy}", opts: Options{UpstreamHostKey: "SHA256:short"}, want: "not a SHA256 fingerprint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			opts.ConfigFile = testutil.WriteFile(t, filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".yaml"), "schema_version: 1\nupstream: "+tc.upstream+"\n")
			opts.LookupEnv = env
			if _, err := Load(opts); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load returned %v, want an error that says %q", err, tc.want)
			}
		})
	}

	if _, err := Load(Options{UpstreamUser: "deploy", LookupEnv: env}); err == nil || !strings.Contains(err.Error(), "need --upstream") {
		t.Errorf("Load with --upstream-user alone returned %v, want an error that says it needs --upstream", err)
	}
}

func TestExplainedUpstreamConfigurationsLoadTheSame(t *testing.T) {
	dir := t.TempDir()
	writeKey(t, filepath.Join(dir, "keys", "deploy"))
	testutil.WriteFile(t, filepath.Join(dir, "known_hosts"), "")
	for name, upstream := range map[string]string{
		"key and known_hosts":   "{address: staging.example.com, user: deploy, key: keys/deploy, known_hosts: known_hosts}",
		"password and host key": "{address: 'staging.example.com:2222', user: deploy, password_env: STAGING_PASSWORD, host_key: " + testFingerprint + "}",
	} {
		t.Run(name, func(t *testing.T) {
			config := testutil.WriteFile(t, filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".yaml"), "schema_version: 1\nupstream: "+upstream+"\nusers: [{name: test, password_env: P}]\n")
			opts := Options{ConfigFile: config, LookupEnv: fakeEnv{"P": "first-secret", "STAGING_PASSWORD": "second-secret"}.lookup}
			want, err := Load(opts)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			explained, err := Explain(opts)
			if err != nil {
				t.Fatalf("Explain: %v", err)
			}
			if strings.Contains(string(explained), "second-secret") || strings.Contains(string(explained), "storage") {
				t.Errorf("the explained configuration shows the upstream's password or storage settings:\n%s", explained)
			}
			elsewhere := testutil.WriteFile(t, filepath.Join(t.TempDir(), "explained.yaml"), string(explained))
			got, err := Load(Options{ConfigFile: elsewhere, LookupEnv: opts.LookupEnv})
			if err != nil {
				t.Fatalf("Load of the explained configuration: %v\n%s", err, explained)
			}
			if !reflect.DeepEqual(got.Upstream, want.Upstream) || !reflect.DeepEqual(got.Users, want.Users) {
				t.Errorf("the explained configuration loads as\n%+v\nwant\n%+v\nexplained:\n%s", got.Upstream, want.Upstream, explained)
			}
		})
	}
}
