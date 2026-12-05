package config

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/upstream"
)

// DefaultUpstreamPasswordEnv is the environment variable holding the
// password for the upstream server when nothing names another or gives a
// key.
const DefaultUpstreamPasswordEnv = "SFTPIT_UPSTREAM_PASSWORD"

// withUpstream says why settings for files of sftpit's own can't be used
// along with an upstream.
const withUpstream = "can't be used with upstream, since sessions pass through to it rather than to files of sftpit's own"

// Upstream is the server that sftpit passes every session through to, in
// place of serving files of its own.
type Upstream struct {
	// Address is the server's host and port.
	Address string

	// User is the account sftpit logs in as.
	User string

	// PasswordEnv names the variable holding Password, which sftpit logs
	// in with unless KeyFile is set.
	PasswordEnv string
	Password    string

	// KeyFile is the absolute path of Key, which sftpit logs in with
	// instead of a password.
	KeyFile string
	Key     ssh.Signer

	// HostKey is the SHA256 fingerprint of a host key of the server's, or
	// KnownHosts the absolute path of a known_hosts file that lists them.
	// With neither, sftpit refuses to start and says which keys the server
	// offers.
	HostKey    string
	KnownHosts string
}

type upstreamConfig struct {
	Address     string `yaml:"address"`
	User        string `yaml:"user"`
	PasswordEnv string `yaml:"password_env,omitempty"`
	Key         string `yaml:"key,omitempty"`
	HostKey     string `yaml:"host_key,omitempty"`
	KnownHosts  string `yaml:"known_hosts,omitempty"`
}

// readUpstream returns the upstream that opts and f set, the options
// taking precedence, with paths resolved against dir and the key read but
// not the password, or nil if neither sets one.
func readUpstream(opts Options, f *upstreamConfig, dir string) (*Upstream, error) {
	if opts.Upstream == "" && f == nil {
		if opts.UpstreamUser != "" || opts.UpstreamKey != "" || opts.UpstreamHostKey != "" {
			return nil, errors.New("--upstream-user, --upstream-key and --upstream-host-key need --upstream")
		}
		return nil, nil
	}
	var file upstreamConfig
	if f != nil {
		file = *f
	}
	address := cmp.Or(opts.Upstream, file.Address)
	if address == "" {
		return nil, errors.New("upstream: address is required")
	}
	u := &Upstream{User: cmp.Or(opts.UpstreamUser, file.User)}
	var err error
	if u.Address, err = withDefaultPort(address); err != nil {
		return nil, err
	}
	if u.User == "" {
		return nil, errors.New("upstream: user is required")
	}

	switch {
	case opts.UpstreamKey != "":
		if u.KeyFile, err = filepath.Abs(opts.UpstreamKey); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
	case file.Key != "" && file.PasswordEnv != "":
		return nil, errors.New("upstream: set key or password_env, not both")
	case file.Key != "":
		u.KeyFile = resolvePath(dir, file.Key)
	default:
		u.PasswordEnv = cmp.Or(file.PasswordEnv, DefaultUpstreamPasswordEnv)
		if !envNamePattern.MatchString(u.PasswordEnv) {
			return nil, fmt.Errorf("upstream: password_env %q is not a valid environment variable name", u.PasswordEnv)
		}
	}
	if u.KeyFile != "" {
		if u.Key, err = upstream.ReadKey(u.KeyFile); err != nil {
			return nil, err
		}
	}

	switch {
	case opts.UpstreamHostKey != "":
		u.HostKey = opts.UpstreamHostKey
	case file.HostKey != "" && file.KnownHosts != "":
		return nil, errors.New("upstream: set host_key or known_hosts, not both")
	case file.HostKey != "":
		u.HostKey = file.HostKey
	case file.KnownHosts != "":
		u.KnownHosts = resolvePath(dir, file.KnownHosts)
		if _, err := os.Stat(u.KnownHosts); err != nil {
			return nil, fmt.Errorf("upstream: known_hosts: %w", err)
		}
	}
	if u.HostKey != "" && !upstream.IsFingerprint(u.HostKey) {
		return nil, fmt.Errorf("upstream: host key %q is not a SHA256 fingerprint, which is SHA256: followed by 43 characters", u.HostKey)
	}
	return u, nil
}

// withDefaultPort returns address with port 22 if it has no port.
func withDefaultPort(address string) (string, error) {
	if _, _, err := net.SplitHostPort(address); err == nil {
		return address, nil
	}
	if _, _, err := net.SplitHostPort(address + ":22"); err != nil {
		return "", fmt.Errorf("upstream: address %q is not a host or a host and port", address)
	}
	return address + ":22", nil
}

// checkWithUpstream reports a setting of cfg, or of f, its configuration
// file, for files of sftpit's own, which can't be used with an upstream.
func checkWithUpstream(cfg *Config, f fileConfig) error {
	switch {
	case cfg.SeedDir != "":
		return errors.New("seed_dir " + withUpstream)
	case cfg.FilesDir != "":
		return errors.New("files_dir " + withUpstream)
	case f.Storage.MaxFileBytes != nil || f.Storage.MaxTotalBytes != nil || f.Storage.MaxFiles != nil || f.Storage.MaxOpenFiles != nil:
		return errors.New("storage limits " + withUpstream)
	case len(f.Policy.ReadOnly) > 0:
		// sftpit could only compare the names clients send, while the
		// upstream server may give other names, or symlinks, to the same
		// files.
		return errors.New("policy.read_only " + withUpstream)
	}
	for i, u := range f.Users {
		if u.Home != "" {
			return fmt.Errorf("users[%d] (%s): home %s", i, u.Name, withUpstream)
		}
	}
	return nil
}
