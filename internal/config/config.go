// Package config loads sftpit's configuration file, applies command-line
// overrides and resolves the secrets the configuration references. It
// validates every scenario, keeps the scenarios saved as files, and explains
// a configuration as the file sftpit reads it as.
//
// Secrets come only from the fields that name an environment variable, such
// as password_env. Each variable is looked up in the process environment
// first and then in the env files the configuration or the command line
// declares. Values from env files are never copied into the process
// environment, and values the configuration does not reference are never
// kept.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sshfront"
)

// schemaVersion is the configuration file format this package reads.
const schemaVersion = 1

// Defaults used when neither the configuration nor the command line sets a
// value.
const (
	DefaultSFTPListen = "127.0.0.1:2122"
	DefaultHTTPListen = "127.0.0.1:8122"
	DefaultUser       = "test"
	DefaultPassword   = "test"
)

// The listen addresses in the container profile, when neither the
// configuration nor the command line sets them: every interface.
const (
	ContainerSFTPListen = ":22"
	ContainerHTTPListen = ":8122"
)

// DefaultLimits returns the storage limits sftpit serve has when the
// configuration sets none.
func DefaultLimits() backend.Limits {
	return backend.Limits{MaxFileBytes: 1 << 30, MaxTotalBytes: 4 << 30, MaxFiles: 10000, MaxOpenFiles: 256}
}

// hostKeyWorkspace selects host keys of the temporary workspace's own, new
// at every start.
const hostKeyWorkspace = "workspace"

// Config is a validated configuration with its secrets resolved.
type Config struct {
	// Profile says which addresses SFTPListen and HTTPListen may be.
	Profile Profile

	// SFTPListen is the address the SFTP server listens on, and HTTPListen
	// the one the control API listens on.
	SFTPListen string
	HTTPListen string

	// ControlHosts are the host names, besides localhost and loopback
	// addresses, that the control API answers to.
	ControlHosts []string

	// HostKeyDir is the absolute path of the directory holding the host
	// keys, or "" for the workspace's own.
	HostKeyDir string

	// MountedHostKeyDir is a directory to take host keys from, as far as
	// it holds them, in place of the workspace's or the user's own. It is
	// "" when host_key is set or none was offered.
	MountedHostKeyDir string

	// ReplyOrder is the order in which each session's replies reach its
	// client.
	ReplyOrder sftpproxy.ReplyOrder

	// LegacyAlgorithms reports whether the server also offers the older
	// algorithms that old clients need.
	LegacyAlgorithms bool

	// SeedDir is the absolute path of the directory whose files the
	// temporary files start with, and a reset restores, or "" for none.
	SeedDir string

	// FilesDir is the absolute path of the host directory served as the
	// files, which resets and restarts leave as they are: files_dir, or the
	// container profile's home directory when folders are mounted in it. ""
	// serves temporary files.
	FilesDir string

	// Limits bound the files and the handles open on them.
	Limits backend.Limits

	// Users are the configured users, with their passwords resolved and
	// their homes cleaned, or the built-in test user if none are configured.
	Users []sshfront.User

	// DefaultCredentials reports whether Users is the built-in test user,
	// because no users were configured.
	DefaultCredentials bool

	// Folders are the folders to make at startup and at every reset, besides
	// the users' homes.
	Folders []Folder

	// Owners are the owners of what each user creates, by name, while the
	// container profile's home directory is served: those of the users
	// given in the atmoz/sftp form.
	Owners map[string]backend.Owner

	// Policy is what clients may do, whatever faults are injected.
	Policy Policy

	// Scenarios are the scenarios that can be turned on: the built-in
	// ones, the configuration's and those saved as files.
	Scenarios *Scenarios

	// Scenario names the scenario to turn on at startup, or is "" for
	// none.
	Scenario string

	// Upstream, if not nil, is the server that every session passes
	// through to, in place of files of sftpit's own.
	Upstream *Upstream

	// Warnings describe problems that do not prevent sftpit from starting.
	Warnings []string
}

// Folder is a folder made at startup and at every reset.
type Folder struct {
	// Path is the folder's absolute SFTP path.
	Path string

	// Owner, if not nil, is given the folder when it is made.
	Owner *backend.Owner
}

// Options are the command-line settings. They take precedence over the
// configuration file.
type Options struct {
	// ConfigFile is the configuration file to read, or "" for none.
	ConfigFile string

	// Profile says which addresses sftpit may listen on, and which it
	// listens on by default.
	Profile Profile

	// SFTPListen and HTTPListen override the configured listen addresses
	// when non-empty.
	SFTPListen string
	HTTPListen string

	// LegacyAlgorithms, if not nil, turns the older algorithms on or off,
	// whatever the configuration says.
	LegacyAlgorithms *bool

	// ControlHosts are host names the control API answers to besides
	// localhost and loopback addresses.
	ControlHosts []string

	// SeedDir overrides the configured seed directory when non-empty.
	SeedDir string

	// FilesDir overrides the configured files directory when non-empty.
	FilesDir string

	// Scenario names the scenario to turn on at startup, or is "" for
	// none.
	Scenario string

	// Upstream, UpstreamUser, UpstreamKey and UpstreamHostKey override the
	// configured upstream's address, user, key file and host key
	// fingerprint when non-empty. A key replaces a configured password, and
	// a host key a configured known_hosts file. Upstream passes sessions
	// through to that server even if none is configured.
	Upstream        string
	UpstreamUser    string
	UpstreamKey     string
	UpstreamHostKey string

	// EnvFiles are read after the configuration's env files, so their
	// values override those.
	EnvFiles []string

	// Users are users to add to the configuration's, each given as
	// name[:password[:uid[:gid[:folder[,folder]...]]]], the form the
	// atmoz/sftp image takes. UsersFile, if it exists, lists more, one to a
	// line, or else LegacyUsersFile, if it exists, and so does the
	// SFTP_USERS environment variable, separated by spaces.
	Users           []string
	UsersFile       string
	LegacyUsersFile string

	// LookupEnv reads the process environment. Nil means os.LookupEnv.
	LookupEnv func(string) (string, bool)

	// UserHostKeyDir holds the host keys when host_key does not place them,
	// so that clients see the same fingerprints at every start. "" leaves
	// them in the temporary workspace, new each time.
	UserHostKeyDir string

	// MountedHostKeyDir is a directory whose host keys are served, those
	// that are there, when the configuration does not set host_key, the
	// way the atmoz/sftp image has them mounted. "" has none.
	MountedHostKeyDir string

	// MountedHomeDir is the directory holding a home for each user given
	// in the atmoz/sftp form, whose .ssh/keys/*.pub files are that user's
	// login keys, the way the image has them mounted. "" has none.
	MountedHomeDir string

	// MountTable lists the mounts, in the format of /proc/self/mountinfo.
	// When one is in MountedHomeDir, other than login keys, sftpit serves
	// MountedHomeDir itself. "" lists none.
	MountTable string

	// UID is the user ID sftpit runs as. Only as root, 0, can it give what
	// each listed user creates to their uid and gid, which it does when
	// MountedHomeDir is set.
	UID int
}

type fileConfig struct {
	SchemaVersion int             `yaml:"schema_version"`
	EnvFile       stringList      `yaml:"env_file,flow,omitempty"`
	ScenariosDir  string          `yaml:"scenarios_dir,omitempty"`
	Server        serverConfig    `yaml:"server"`
	Storage       storageConfig   `yaml:"storage,omitempty"`
	Upstream      *upstreamConfig `yaml:"upstream,omitempty"`
	Users         []userConfig    `yaml:"users,omitempty"`
	Policy        policyConfig    `yaml:"policy,omitempty"`

	Scenarios map[string]Scenario `yaml:"scenarios,omitempty"`
}

type storageConfig struct {
	SeedDir       string `yaml:"seed_dir,omitempty"`
	FilesDir      string `yaml:"files_dir,omitempty"`
	MaxFileBytes  *int64 `yaml:"max_file_bytes,omitempty"`
	MaxTotalBytes *int64 `yaml:"max_total_bytes,omitempty"`
	MaxFiles      *int64 `yaml:"max_files,omitempty"`
	MaxOpenFiles  *int64 `yaml:"max_open_files,omitempty"`
}

type serverConfig struct {
	SFTPListen string `yaml:"sftp_listen"`
	HTTPListen string `yaml:"http_listen"`
	HostKey    string `yaml:"host_key"`
	ReplyOrder string `yaml:"reply_order"`

	LegacyAlgorithms bool `yaml:"legacy_algorithms,omitempty"`
}

// replyOrders are the reply orders a configuration names.
var replyOrders = map[string]sftpproxy.ReplyOrder{
	"request":    sftpproxy.RequestOrder,
	"completion": sftpproxy.CompletionOrder,
}

type userConfig struct {
	Name           string `yaml:"name"`
	PasswordEnv    string `yaml:"password_env,omitempty"`
	AuthorizedKeys string `yaml:"authorized_keys,omitempty"`
	Home           string `yaml:"home"`
}

// stringList accepts either a single string or a list of strings.
type stringList []string

func (l *stringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		var s string
		if err := n.Decode(&s); err != nil {
			return err
		}
		*l = stringList{s}
		return nil
	case yaml.SequenceNode:
		var ss []string
		if err := n.Decode(&ss); err != nil {
			return err
		}
		*l = ss
		return nil
	}
	return fmt.Errorf("line %d: expected a string or a list of strings", n.Line)
}

// MarshalYAML writes a list of one as a single string.
func (l stringList) MarshalYAML() (any, error) {
	if len(l) == 1 {
		return l[0], nil
	}
	return flowNode([]string(l))
}

// flowNode returns v as a YAML node in the flow style, such as [a, b].
func flowNode(v any) (*yaml.Node, error) {
	n := new(yaml.Node)
	if err := n.Encode(v); err != nil {
		return nil, err
	}
	n.Style = yaml.FlowStyle
	return n, nil
}

// Load reads the configuration file named in opts, if any, applies the
// command-line overrides and resolves every referenced secret. It starts no
// listeners and writes nothing.
func Load(opts Options) (*Config, error) {
	r, err := read(opts)
	if err != nil {
		return nil, err
	}
	if up := r.cfg.Upstream; up != nil && slices.Contains(r.secrets.missing, up.PasswordEnv) {
		return nil, fmt.Errorf("upstream: %s is not set in %s; set it to the password for %s on %s, or log in with a key", up.PasswordEnv, r.secrets.searched, up.User, up.Address)
	}
	if err := r.secrets.check(); err != nil {
		return nil, err
	}
	return r.cfg, nil
}

// reading is a configuration as read from its file.
type reading struct {
	cfg *Config

	// file is the configuration file as decoded, and dir the directory its
	// relative paths are resolved against. filesDir is the files directory
	// the file or the options set, not a mounted one. envFiles are the env
	// files read, in order, and secrets is what they and the environment
	// held.
	file     fileConfig
	dir      string
	filesDir string
	envFiles []string
	secrets  secretLookup

	// listed are the users that come from outside the file, as they are
	// used.
	listed []listedUser
}

// read reads the configuration as Load does, but does not check that every
// secret is set, which Explain reports instead. Every path it gives is
// absolute.
func read(opts Options) (*reading, error) {
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	f, dir, err := readFile(opts.ConfigFile)
	if err != nil {
		return nil, err
	}

	sftpListen, httpListen := opts.Profile.defaultListen()
	cfg := &Config{
		Profile:    opts.Profile,
		SFTPListen: cmp.Or(opts.SFTPListen, f.Server.SFTPListen, sftpListen),
		HTTPListen: cmp.Or(opts.HTTPListen, f.Server.HTTPListen, httpListen),

		LegacyAlgorithms: f.Server.LegacyAlgorithms,
	}
	if opts.LegacyAlgorithms != nil {
		cfg.LegacyAlgorithms = *opts.LegacyAlgorithms
	}
	warnings, err := checkListens(opts.Profile, cfg.SFTPListen, cfg.HTTPListen)
	if err != nil {
		return nil, err
	}
	if err := checkControlHosts(opts.ControlHosts); err != nil {
		return nil, err
	}
	cfg.ControlHosts = opts.ControlHosts
	if cfg.ReplyOrder, err = replyOrder(f.Server.ReplyOrder); err != nil {
		return nil, err
	}
	if cfg.SeedDir, cfg.FilesDir, err = storageDirs(opts, f.Storage, dir); err != nil {
		return nil, err
	}
	filesDir := cfg.FilesDir
	cfg.HostKeyDir = hostKeyDir(f.Server.HostKey, dir, opts.UserHostKeyDir)
	if f.Server.HostKey == "" {
		cfg.MountedHostKeyDir = opts.MountedHostKeyDir
	}
	if cfg.Limits, err = f.Storage.limits(); err != nil {
		return nil, err
	}
	if cfg.Upstream, err = readUpstream(opts, f.Upstream, dir); err != nil {
		return nil, err
	}
	if cfg.Upstream != nil {
		if err := checkWithUpstream(cfg, f); err != nil {
			return nil, err
		}
	}

	if err := validateUsers(f.Users); err != nil {
		return nil, err
	}
	envFiles, err := envFilePaths(dir, f.EnvFile, opts.EnvFiles)
	if err != nil {
		return nil, err
	}
	secrets, err := lookupSecrets(referencedSecrets(f.Users, cfg.Upstream), envFiles, lookupEnv)
	if err != nil {
		return nil, err
	}
	if cfg.Upstream != nil && cfg.Upstream.PasswordEnv != "" {
		cfg.Upstream.Password = secrets.values[cfg.Upstream.PasswordEnv]
	}
	warnings = append(warnings, secrets.warnings...)
	cfg.Warnings = warnings
	if cfg.Users, err = resolveUsers(f.Users, dir, secrets.values); err != nil {
		return nil, err
	}
	listed, err := listedUsers(usersFile(opts.UsersFile, opts.LegacyUsersFile), opts.Users, lookupEnv)
	if err != nil {
		return nil, err
	}
	listed, repeats := withoutRepeats(cfg.Users, listed)
	cfg.Warnings = append(cfg.Warnings, repeats...)
	homes, err := serveMountedHomes(cfg, opts)
	if err != nil {
		return nil, err
	}
	ownListedFiles(cfg, opts, listed)
	if err := withListed(cfg, listed, opts.MountedHomeDir, homes); err != nil {
		return nil, err
	}
	if len(cfg.Users) == 0 {
		cfg.Users = []sshfront.User{{Name: DefaultUser, Password: DefaultPassword, Home: "/"}}
		cfg.DefaultCredentials = true
	}

	if cfg.Policy, err = f.Policy.policy(cfg.Users); err != nil {
		return nil, err
	}
	if cfg.Scenarios, err = openScenarios(opts, f, dir, cfg.Users); err != nil {
		return nil, err
	}
	cfg.Scenario = opts.Scenario
	return &reading{cfg: cfg, file: f, dir: dir, filesDir: filesDir, envFiles: envFiles, secrets: secrets, listed: listed}, nil
}

// serveMountedHomes sets cfg to serve the mounted home directory itself, if
// folders are mounted in it and no files directory is set. It returns the
// SFTP path of the directory that holds the listed users' homes.
func serveMountedHomes(cfg *Config, opts Options) (string, error) {
	if opts.MountTable == "" || opts.MountedHomeDir == "" || cfg.FilesDir != "" {
		return "/home", nil
	}
	mounted, err := mountedWithin(opts.MountTable, opts.MountedHomeDir)
	if err != nil || !mounted {
		return "/home", err
	}
	if cfg.Upstream != nil {
		return "", fmt.Errorf("folders mounted in %s %s", opts.MountedHomeDir, withUpstream)
	}
	if cfg.SeedDir != "" {
		return "", fmt.Errorf("seed_dir can't be used with folders mounted in %s, which is served as it is", opts.MountedHomeDir)
	}
	cfg.FilesDir = opts.MountedHomeDir
	return "/", nil
}

// ownListedFiles gives what each listed user creates to their uid and gid,
// as the atmoz/sftp image does, when sftpit runs where that image would,
// with MountedHomeDir set, and as root, which alone can set owners. Not as
// root, it warns that they have none.
func ownListedFiles(cfg *Config, opts Options, listed []listedUser) {
	if opts.MountedHomeDir == "" || len(listed) == 0 || cfg.Upstream != nil {
		return
	}
	if opts.UID != 0 {
		cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("not running as root, so what clients create belongs to uid %d, not to each user's uid", opts.UID))
		return
	}
	cfg.Owners = listedOwners(listed)
}

// readFile returns the configuration file name as decoded, or an empty one
// for "", and the directory its relative paths are resolved against.
func readFile(name string) (fileConfig, string, error) {
	dir, err := filepath.Abs(filepath.Dir(cmp.Or(name, ".")))
	if err != nil {
		return fileConfig{}, "", fmt.Errorf("config: %w", err)
	}
	if name == "" {
		return fileConfig{}, dir, nil
	}
	f, err := decodeFile(name)
	if err != nil {
		return fileConfig{}, "", err
	}
	return *f, dir, nil
}

// checkListens checks the SFTP and control API listen addresses against
// profile, and returns its warnings about them.
func checkListens(profile Profile, sftpListen, httpListen string) ([]string, error) {
	var warnings []string
	for _, listen := range []struct{ setting, addr string }{{"sftp_listen", sftpListen}, {"http_listen", httpListen}} {
		warning, err := profile.checkListen(listen.setting, listen.addr)
		if err != nil {
			return nil, err
		}
		if warning != "" {
			warnings = append(warnings, warning)
		}
	}
	return warnings, nil
}

// checkControlHosts reports the first of names that the control API cannot
// answer to.
func checkControlHosts(names []string) error {
	for _, name := range names {
		if err := checkControlHost(name); err != nil {
			return err
		}
	}
	return nil
}

// replyOrder returns the reply order that name, the configured reply_order,
// names, or the default for "".
func replyOrder(name string) (sftpproxy.ReplyOrder, error) {
	if name == "" {
		return 0, nil
	}
	order, ok := replyOrders[name]
	if !ok {
		return 0, fmt.Errorf("reply_order %q is not request or completion", name)
	}
	return order, nil
}

// storageDirs returns the seed and files directories, each from opts or
// else from s, resolved against dir, and checked, or "" for those that
// neither sets. Both cannot be set, since a seed is restored only into
// temporary files.
func storageDirs(opts Options, s storageConfig, dir string) (seedDir, filesDir string, err error) {
	seedDir = opts.SeedDir
	if seedDir == "" && s.SeedDir != "" {
		seedDir = resolvePath(dir, s.SeedDir)
	}
	if seedDir != "" {
		if seedDir, err = checkFixtureDir("seed_dir", seedDir); err != nil {
			return "", "", err
		}
	}
	filesDir = opts.FilesDir
	if filesDir == "" && s.FilesDir != "" {
		filesDir = resolvePath(dir, s.FilesDir)
	}
	if filesDir == "" {
		return seedDir, "", nil
	}
	if seedDir != "" {
		return "", "", errors.New("seed_dir can't be used with files_dir, which is served as it is")
	}
	if filesDir, err = checkFilesDir(filesDir); err != nil {
		return "", "", err
	}
	return seedDir, filesDir, nil
}

// hostKeyDir returns the directory of the host keys: hostKey, the
// configured host_key, resolved against dir, or userDir if it is not set,
// or "" for keys new at every start.
func hostKeyDir(hostKey, dir, userDir string) string {
	switch hostKey {
	case "":
		return userDir
	case hostKeyWorkspace:
		return ""
	}
	return resolvePath(dir, hostKey)
}

// envFilePaths returns the absolute paths of the env files to read: those
// of the configuration file, resolved against dir, and then those of the
// command line.
func envFilePaths(dir string, configured, given []string) ([]string, error) {
	paths := make([]string, 0, len(configured)+len(given))
	for _, name := range configured {
		paths = append(paths, resolvePath(dir, name))
	}
	for _, name := range given {
		abs, err := filepath.Abs(name)
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		paths = append(paths, abs)
	}
	return paths, nil
}

// resolveUsers resolves the configured users against dir and secrets.
func resolveUsers(configured []userConfig, dir string, secrets map[string]string) ([]sshfront.User, error) {
	users := make([]sshfront.User, 0, len(configured))
	for i, u := range configured {
		user, err := u.resolve(dir, secrets)
		if err != nil {
			return nil, fmt.Errorf("users[%d] (%s): %w", i, u.Name, err)
		}
		users = append(users, user)
	}
	return users, nil
}

// openScenarios returns the scenarios of f, with those saved as files in
// its scenarios directory, resolved against dir, and checks that the
// scenario opts names, if any, is one of them.
func openScenarios(opts Options, f fileConfig, dir string, users []sshfront.User) (*Scenarios, error) {
	defaultDir := defaultScenariosDir
	if opts.ConfigFile == "" {
		defaultDir = defaultScenariosDirWithoutConfig
	}
	scenarios, err := NewScenarios(resolvePath(dir, cmp.Or(f.ScenariosDir, defaultDir)), f.Scenarios, users)
	if err != nil {
		return nil, err
	}
	if err := scenarios.checkFiles(); err != nil {
		return nil, err
	}
	if opts.Scenario != "" {
		if _, err := scenarios.Get(opts.Scenario); err != nil {
			return nil, err
		}
	}
	return scenarios, nil
}

func decodeFile(name string) (*fileConfig, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var f fileConfig
	if err := decodeStrict(data, &f, &f.SchemaVersion); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return &f, nil
}

// decodeStrict decodes data, a single YAML document, into v, refusing
// fields that v does not have, and checks the schema version it sets in
// version.
func decodeStrict(data []byte, v any, version *int) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("the file is empty; it needs at least schema_version: %d", schemaVersion)
		}
		return err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return errors.New("expected a single YAML document")
	}
	switch *version {
	case schemaVersion:
	case 0:
		return fmt.Errorf("schema_version is required; use schema_version: %d", schemaVersion)
	default:
		return fmt.Errorf("schema_version %d is not supported; this sftpit reads version %d", *version, schemaVersion)
	}
	return nil
}

// resolvePath resolves a path from the configuration file against the
// file's directory rather than the working directory.
func resolvePath(dir, name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(dir, name)
}

// checkFixtureDir requires field's directory to exist and refuses the
// filesystem root and the home directory, whose whole trees would be copied.
func checkFixtureDir(field, name string) (string, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s %s is not a directory", field, abs)
	}
	if isRootOrHome(abs) {
		return "", fmt.Errorf("%s %s would copy the whole tree under it; use a directory of test fixtures", field, abs)
	}
	return abs, nil
}

// isRootOrHome reports whether the absolute path abs is the filesystem root
// or the home directory.
func isRootOrHome(abs string) bool {
	if filepath.Dir(abs) == abs {
		return true
	}
	home, err := os.UserHomeDir()
	return err == nil && sameFile(abs, home)
}

// checkFilesDir requires the files directory to exist and refuses the
// filesystem root and the home directory, whose whole trees clients could
// change.
func checkFilesDir(name string) (string, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return "", fmt.Errorf("files_dir: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("files_dir: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("files_dir %s is not a directory", abs)
	}
	if isRootOrHome(abs) {
		return "", fmt.Errorf("files_dir %s is the filesystem root or the home directory; use a directory of its own", abs)
	}
	return abs, nil
}

// limits returns the configured storage limits, with the default for each
// one left unset. A limit can be set to any value of at least 1, but not
// turned off.
func (s storageConfig) limits() (backend.Limits, error) {
	limits := DefaultLimits()
	settings := []struct {
		name  string
		value *int64
		limit *int64
	}{
		{"max_file_bytes", s.MaxFileBytes, &limits.MaxFileBytes},
		{"max_total_bytes", s.MaxTotalBytes, &limits.MaxTotalBytes},
		{"max_files", s.MaxFiles, &limits.MaxFiles},
		{"max_open_files", s.MaxOpenFiles, &limits.MaxOpenFiles},
	}
	for _, setting := range settings {
		if setting.value == nil {
			continue
		}
		if *setting.value < 1 {
			return backend.Limits{}, fmt.Errorf("%s is %d; storage limits must be at least 1 and cannot be turned off", setting.name, *setting.value)
		}
		*setting.limit = *setting.value
	}
	return limits, nil
}

func sameFile(a, b string) bool {
	ai, errA := os.Stat(a)
	bi, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ai, bi)
}

// checkUser reports a user that users does not have.
func checkUser(name string, users []sshfront.User) error {
	if !slices.ContainsFunc(users, func(u sshfront.User) bool { return u.Name == name }) {
		return fmt.Errorf("user %q is not a configured user", name)
	}
	return nil
}

func validateUsers(users []userConfig) error {
	seen := make(map[string]int, len(users))
	for i, u := range users {
		field := fmt.Sprintf("users[%d]", i)
		if u.Name == "" {
			return fmt.Errorf("%s: name is required", field)
		}
		field += " (" + u.Name + ")"
		if j, ok := seen[u.Name]; ok {
			return fmt.Errorf("%s: users[%d] has the same name", field, j)
		}
		seen[u.Name] = i
		if u.PasswordEnv == "" && u.AuthorizedKeys == "" {
			return fmt.Errorf("%s: set password_env, authorized_keys or both", field)
		}
		if u.PasswordEnv != "" && !envNamePattern.MatchString(u.PasswordEnv) {
			return fmt.Errorf("%s: password_env %q is not a valid environment variable name", field, u.PasswordEnv)
		}
		if u.Home != "" && (!path.IsAbs(u.Home) || strings.ContainsRune(u.Home, 0)) {
			return fmt.Errorf("%s: home %q must be an absolute SFTP path, such as /%s", field, u.Home, u.Name)
		}
	}
	return nil
}

// referencedSecrets returns the names of the variables that hold the
// passwords of users and of up, the upstream, if not nil.
func referencedSecrets(users []userConfig, up *Upstream) map[string]bool {
	names := make(map[string]bool)
	if up != nil && up.PasswordEnv != "" {
		names[up.PasswordEnv] = true
	}
	for _, u := range users {
		if u.PasswordEnv != "" {
			names[u.PasswordEnv] = true
		}
	}
	return names
}

func (u userConfig) resolve(dir string, secrets map[string]string) (sshfront.User, error) {
	user := sshfront.User{Name: u.Name, Home: path.Clean(u.Home)}
	if u.Home == "" {
		user.Home = "/"
	}
	if u.PasswordEnv != "" {
		user.Password = secrets[u.PasswordEnv]
	}
	if u.AuthorizedKeys != "" {
		keys, err := readAuthorizedKeys(resolvePath(dir, u.AuthorizedKeys))
		if err != nil {
			return sshfront.User{}, err
		}
		user.AuthorizedKeys = keys
	}
	return user, nil
}

// readAuthorizedKeys reads a file in OpenSSH's authorized_keys format.
// Options such as from= or command= are rejected rather than ignored,
// because sftpit cannot enforce them.
func readAuthorizedKeys(name string) ([]ssh.PublicKey, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var keys []ssh.PublicKey
	for _, l := range authorizedKeyLines(data) {
		if l.err != nil {
			return nil, fmt.Errorf("%s:%d: %w", name, l.number, l.err)
		}
		if len(l.options) > 0 {
			return nil, fmt.Errorf("%s:%d: key options such as %q are not supported", name, l.number, l.options[0])
		}
		keys = append(keys, l.key)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s: no keys found", name)
	}
	return keys, nil
}

// authorizedKeyLine is a line of an authorized_keys file that is neither
// blank nor a comment: its key and options, or the error parsing it.
type authorizedKeyLine struct {
	number  int
	key     ssh.PublicKey
	options []string
	err     error
}

// authorizedKeyLines parses each line of data that is neither blank nor a
// comment.
func authorizedKeyLines(data []byte) []authorizedKeyLine {
	var lines []authorizedKeyLine
	for i, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		l := authorizedKeyLine{number: i + 1}
		l.key, _, l.options, _, l.err = ssh.ParseAuthorizedKey(line)
		lines = append(lines, l)
	}
	return lines
}

// secretLookup is what looking up the referenced variables found.
type secretLookup struct {
	// values holds each variable found, and sources where it was found:
	// "the environment" or the env file's path.
	values, sources map[string]string

	// missing are the variables found nowhere, and searched says where
	// they were looked for.
	missing  []string
	searched string

	warnings []string
}

// lookupSecrets looks up each variable in names, first in the process
// environment and then in envFiles, where a later file overrides an earlier
// one. An env file that does not exist is skipped, so a configuration can
// declare a git-ignored file that CI replaces with real environment
// variables.
func lookupSecrets(names map[string]bool, envFiles []string, lookupEnv func(string) (string, bool)) (secretLookup, error) {
	l := secretLookup{values: make(map[string]string, len(names)), sources: make(map[string]string, len(names))}
	missing := make(map[string]bool)
	for name := range names {
		if value, ok := lookupEnv(name); ok {
			l.values[name], l.sources[name] = value, "the environment"
		} else {
			missing[name] = true
		}
	}

	var searched []string
	for _, file := range envFiles {
		values, warning, err := readEnvFile(file, missing)
		if errors.Is(err, fs.ErrNotExist) {
			searched = append(searched, file+" (not found)")
			continue
		}
		if err != nil {
			return secretLookup{}, fmt.Errorf("env file: %w", err)
		}
		searched = append(searched, file)
		if warning != "" {
			l.warnings = append(l.warnings, warning)
		}
		for name, v := range values {
			l.values[name], l.sources[name] = v.value, file
		}
	}

	for _, name := range slices.Sorted(maps.Keys(missing)) {
		if _, ok := l.values[name]; !ok {
			l.missing = append(l.missing, name)
		}
	}
	l.searched = "the environment"
	if len(searched) > 0 {
		l.searched += " or " + strings.Join(searched, ", ")
	}
	return l, nil
}

// check reports the first variable that is missing or empty.
func (l secretLookup) check() error {
	if len(l.missing) > 0 {
		return fmt.Errorf("%s is not set in %s", l.missing[0], l.searched)
	}
	for _, name := range slices.Sorted(maps.Keys(l.values)) {
		if l.values[name] == "" {
			return fmt.Errorf("%s is set but empty", name)
		}
	}
	return nil
}
