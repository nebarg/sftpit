package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/control"
	"github.com/nebarg/sftpit/internal/runs"
	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/upstream"
)

const serveUsage = `Usage: sftpit serve [flags] [user...]

Runs an SFTP server on a loopback address, or in a container on every
interface, until interrupted, with a control API over HTTP that turns
faults on and off and resets the server. Files are temporary: a reset
restores the starting files, and they are deleted when sftpit stops. With
--files-dir, the files are those of a folder, which resets and restarts
leave as they are.

Flags:
  --profile NAME       loopback (the default) listens only on loopback
                       addresses; container listens on every interface by
                       default, for other containers on its network
  --config FILE        read settings, users and scenarios from FILE
  --scenario NAME      turn on the scenario NAME at startup: a built-in
                       one, one in the config or a saved one; a reset
                       turns it off
  --sftp-listen ADDR   listen on ADDR instead of the configured address
                       (default 127.0.0.1:2122, or :22 in the container
                       profile; port 0 picks a free port)
  --http-listen ADDR   serve the control API on ADDR instead of the
                       configured address (default 127.0.0.1:8122, or
                       :8122 in the container profile)
  --control-host NAME  also answer control API requests addressed to NAME,
                       such as a compose service's name; may be repeated
  --legacy-algorithms  also offer older key exchanges, ciphers and the SHA-1
                       RSA host key signature, for old clients that cannot
                       connect otherwise, and the older key exchanges and
                       ciphers when connecting to an --upstream server
  --seed-dir DIR       start with a copy of the files under DIR, as they
                       are at startup, which a reset restores
  --files-dir DIR      serve the files in DIR, which must exist, and keep
                       what clients write there; cannot be used with
                       --seed-dir
  --upstream ADDR      pass every session through to the SFTP server at
                       ADDR, host or host:port, such as a staging server,
                       instead of serving files; faults still apply
  --upstream-user NAME log in to the upstream server as NAME, with the
                       password in SFTPIT_UPSTREAM_PASSWORD
  --upstream-key FILE  log in with the private key in FILE instead, which
                       must not need a passphrase
  --upstream-host-key SHA256:...
                       the fingerprint of the upstream server's host key;
                       without it, sftpit refuses to start and prints the
                       keys the server offers
  --env-file FILE      also read secrets from FILE; may be repeated, and
                       later files override earlier ones
  --ready-file FILE    once listening, write the addresses, files folder and
                       host-key fingerprints to FILE as JSON, for a test
                       harness; FILE is removed at exit
  --log-level LEVEL    log at LEVEL: debug, which adds every SFTP request,
                       info (the default), warn or error

Users can be given after the flags, each as name:password or
name:password:uid:gid:folder,folder, the form the atmoz/sftp image takes.
Each of these users has a home of their own, /home/name in the files,
which they see as /, and cannot reach other users' files. The folders are
made in it at startup and at every reset. The SFTP_USERS
environment variable lists users in the same form, separated by spaces,
and so does /etc/sftp/users.conf in the container profile, one to a line,
or /etc/sftp-users.conf if only that exists. A user given more than once
is added only the first time. In the container profile the keys in the
files in /home/name/.ssh/keys are that user's login keys, and the password
may be left empty, or left out in the variable and the files.

When folders are mounted in /home in the container profile, and
--files-dir is not given, /home itself is served and kept, as with
--files-dir: a home is /name in the files, and what each user creates
belongs to their uid and gid, as it would with the atmoz/sftp image.
--seed-dir cannot be used then.
`

// containerUsersFile lists users in the container profile, where the
// atmoz/sftp image reads them from, and containerLegacyUsersFile lists them
// in its place if only it exists, as that image still reads its former path.
const (
	containerUsersFile       = "/etc/sftp/users.conf"
	containerLegacyUsersFile = "/etc/sftp-users.conf"
)

// containerHostKeyDir holds host keys in the container profile, where the
// atmoz/sftp image has them mounted. Tests replace it so that they never
// read the host's own keys.
var containerHostKeyDir = "/etc/ssh"

// containerHomeDir holds each listed user's .ssh/keys directory in the
// container profile, where the atmoz/sftp image has them mounted. Tests
// replace it so that they never read the host's own /home.
var containerHomeDir = "/home"

// containerMountTable lists the container's mounts, among which serve looks
// for folders mounted in containerHomeDir. Tests replace it so that the
// host's own mounts never count.
var containerMountTable = "/proc/self/mountinfo"

func serve(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	opts := config.Options{}
	flags.Func("profile", "", func(s string) (err error) {
		opts.Profile, err = config.ParseProfile(s)
		return err
	})
	flags.StringVar(&opts.ConfigFile, "config", "", "")
	flags.StringVar(&opts.SFTPListen, "sftp-listen", "", "")
	flags.StringVar(&opts.HTTPListen, "http-listen", "", "")
	flags.Func("control-host", "", func(name string) error {
		opts.ControlHosts = append(opts.ControlHosts, name)
		return nil
	})
	var legacy bool
	flags.BoolVar(&legacy, "legacy-algorithms", false, "")
	flags.StringVar(&opts.SeedDir, "seed-dir", "", "")
	flags.StringVar(&opts.FilesDir, "files-dir", "", "")
	flags.StringVar(&opts.Scenario, "scenario", "", "")
	flags.StringVar(&opts.Upstream, "upstream", "", "")
	flags.StringVar(&opts.UpstreamUser, "upstream-user", "", "")
	flags.StringVar(&opts.UpstreamKey, "upstream-key", "", "")
	flags.StringVar(&opts.UpstreamHostKey, "upstream-host-key", "", "")
	var readyPath string
	flags.StringVar(&readyPath, "ready-file", "", "")
	var logLevel slog.Level
	flags.Func("log-level", "", func(s string) error {
		if err := logLevel.UnmarshalText([]byte(s)); err != nil || !slices.Contains(logLevels, logLevel) {
			return fmt.Errorf("log level %q is not debug, info, warn or error", s)
		}
		return nil
	})
	flags.Func("env-file", "", func(name string) error {
		opts.EnvFiles = append(opts.EnvFiles, name)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, serveUsage)
			return exitOK
		}
		fmt.Fprintf(stderr, "sftpit serve: %v\n\n%s", err, serveUsage)
		return exitUsage
	}
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "legacy-algorithms" {
			opts.LegacyAlgorithms = &legacy
		}
	})
	// Flag parsing stops at the first user, so a flag after it is left
	// here, where it would pass for a user if it contained a colon.
	if i := slices.IndexFunc(flags.Args(), func(arg string) bool { return strings.HasPrefix(arg, "-") }); i >= 0 {
		fmt.Fprintf(stderr, "sftpit serve: %q comes after the users; put flags before them\n", flags.Args()[i])
		return exitUsage
	}
	// Any other argument that is not a user is a mistake too.
	if stray := slices.DeleteFunc(slices.Clone(flags.Args()), func(arg string) bool { return strings.Contains(arg, ":") }); len(stray) > 0 {
		fmt.Fprintf(stderr, "sftpit serve: unexpected arguments %q\n", stray)
		return exitUsage
	}
	opts.Users = flags.Args()
	if readyPath != "" {
		if err := prepareReadyFile(readyPath); err != nil {
			fmt.Fprintf(stderr, "sftpit serve: --ready-file: %v\n", err)
			return exitUsage
		}
	}

	setProfileInputs(&opts, "serve", stderr)
	cfg, err := config.Load(opts)
	if err != nil {
		fmt.Fprintf(stderr, "sftpit serve: %v\n", err)
		return exitUsage
	}
	for _, warning := range cfg.Warnings {
		fmt.Fprintf(stderr, "sftpit serve: warning: %s\n", warning)
	}
	if err := runServer(ctx, cfg, readyPath, logLevel, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "sftpit serve: %v\n", err)
		if hostKeyErr, ok := errors.AsType[*upstream.HostKeyError](err); ok {
			if cfg.Upstream.HostKey == "" && cfg.Upstream.KnownHosts == "" {
				fmt.Fprintf(stderr, "To trust %s, confirm one of its keys with whoever runs it, then give it with\n--upstream-host-key, or as host_key under upstream in the config file:\n  --upstream-host-key %s\n",
					hostKeyErr.Address, ssh.FingerprintSHA256(hostKeyErr.Offered[0]))
			}
			return exitUsage
		}
		if errors.Is(err, backend.ErrUnsupportedFile) || errors.Is(err, backend.ErrLimit) ||
			errors.Is(err, runs.ErrSeedOverlapsWorkspace) {
			return exitUsage
		}
		return exitFailure
	}
	return exitOK
}

// runServer serves SFTP and the control API until ctx is cancelled, then
// shuts down and deletes its temporary workspace. If readyPath is set, it writes
// the ready file there once it serves, and removes it as it shuts down.
func runServer(ctx context.Context, cfg *config.Config, readyPath string, logLevel slog.Level, stdout, stderr io.Writer) (err error) {
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: logLevel}))

	// Listening first makes a busy port fail before anything is made.
	sftpLn, err := listen(cfg.Profile, "sftp_listen", cfg.SFTPListen)
	if err != nil {
		return err
	}
	httpLn, err := listen(cfg.Profile, "http_listen", cfg.HTTPListen)
	if err != nil {
		sftpLn.Close()
		return err
	}
	serving := false
	defer func() {
		if !serving {
			sftpLn.Close()
			httpLn.Close()
		}
	}()

	workspace, err := runs.NewWorkspace()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, workspace.Close()) }()
	hostKeys, hostKeyDir, err := openHostKeys(cfg, workspace)
	if err != nil {
		return err
	}
	var passThrough *runs.Upstream
	var upstreamKey ssh.PublicKey
	if cfg.Upstream != nil {
		up, err := connectUpstream(ctx, cfg.Upstream, cfg.LegacyAlgorithms, hostKeys)
		if err != nil {
			if ctx.Err() != nil {
				// Stopped while connecting, which is not a failure.
				return nil
			}
			return err
		}
		passThrough, upstreamKey = &runs.Upstream{Address: cfg.Upstream.Address, Open: up.Open}, up.HostKey()
	}
	manager, err := runs.Start(workspace, runs.Options{
		Server:     sshfront.Config{HostKeys: hostKeys, Users: cfg.Users, LegacyAlgorithms: cfg.LegacyAlgorithms, Logger: logger},
		SeedDir:    cfg.SeedDir,
		FilesDir:   cfg.FilesDir,
		Folders:    cfg.Folders,
		Owners:     cfg.Owners,
		Limits:     cfg.Limits,
		ReplyOrder: cfg.ReplyOrder,
		Policy:     cfg.Policy,
		Scenarios:  cfg.Scenarios,
		Scenario:   cfg.Scenario,
		Upstream:   passThrough,
		Logger:     logger,
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, manager.Close()) }()

	srv := manager.Server()
	sftp := &announcedListener{Listener: sftpLn, taken: make(chan struct{})}
	sftpServed := make(chan error, 1)
	go func() { sftpServed <- srv.Serve(sftp) }()
	api := &http.Server{
		Handler:           control.Handler(manager, control.Options{Hosts: cfg.ControlHosts, Server: serverInfo(cfg, sftpLn.Addr().String(), manager.FilesDir(), upstreamKey, hostKeys)}),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	apiServed := make(chan error, 1)
	go func() { apiServed <- api.Serve(httpLn) }()
	serving = true

	// Announcing only once Serve has the listener means a client that then
	// connects is served, or refused if the run starts with an outage.
	<-sftp.taken
	if readyPath != "" {
		ready := newReadyFile(sftpLn.Addr().String(), httpLn.Addr().String(), manager.FilesDir(), upstreamAddress(cfg), hostKeys)
		err = writeReadyFile(readyPath, ready)
	}
	if err == nil {
		printBanner(stdout, sftpLn.Addr().String(), httpLn.Addr().String(), manager.FilesDir(), upstreamKey, hostKeys, hostKeyDir, cfg)
		select {
		case <-ctx.Done():
			fmt.Fprintln(stdout, "Stopping.")
		case err = <-sftpServed:
			sftpServed = nil
		case err = <-apiServed:
			apiServed = nil
		}
		if readyPath != "" {
			// A harness may have removed the file, or its directory, first.
			if removeErr := os.Remove(readyPath); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
				err = errors.Join(err, fmt.Errorf("remove ready file: %w", removeErr))
			}
		}
	}
	err = errors.Join(err, stopAPI(api, apiStopTimeout, logger), srv.Close())
	// Once closed, each server returns that it was closed; any other error
	// is one it failed with.
	if sftpServed != nil {
		if serveErr := <-sftpServed; !errors.Is(serveErr, sshfront.ErrServerClosed) {
			err = errors.Join(err, serveErr)
		}
	}
	if apiServed != nil {
		if serveErr := <-apiServed; !errors.Is(serveErr, http.ErrServerClosed) {
			err = errors.Join(err, serveErr)
		}
	}
	return err
}

// connectUpstream connects to the server that sessions pass through to,
// as cfg says, also offering insecure algorithms if legacy is set, and
// checks that it is not this sftpit, which serves hostKeys.
func connectUpstream(ctx context.Context, cfg *config.Upstream, legacy bool, hostKeys []ssh.Signer) (*upstream.Upstream, error) {
	own := make([]ssh.PublicKey, len(hostKeys))
	for i, key := range hostKeys {
		own[i] = key.PublicKey()
	}
	return upstream.Connect(ctx, upstream.Config{
		Address:          cfg.Address,
		User:             cfg.User,
		Password:         cfg.Password,
		Key:              cfg.Key,
		HostKey:          cfg.HostKey,
		KnownHosts:       cfg.KnownHosts,
		OwnHostKeys:      own,
		LegacyAlgorithms: legacy,
	})
}

// upstreamAddress returns the address of the server that sessions pass
// through to, or "" if they do not.
func upstreamAddress(cfg *config.Config) string {
	if cfg.Upstream == nil {
		return ""
	}
	return cfg.Upstream.Address
}

// openHostKeys returns the host keys to serve and the directory they come
// from, "" for the workspace's own. Keys found in the mounted directory are
// served as they are, and only those; otherwise they are loaded from the
// configured directory or the workspace, and created there if missing.
func openHostKeys(cfg *config.Config, workspace *runs.Workspace) ([]ssh.Signer, string, error) {
	if cfg.MountedHostKeyDir != "" {
		keys, err := sshfront.LoadHostKeys(cfg.MountedHostKeyDir, cfg.LegacyAlgorithms)
		if err != nil || len(keys) > 0 {
			return keys, cfg.MountedHostKeyDir, err
		}
	}
	keys, err := sshfront.LoadOrCreateHostKeys(cmp.Or(cfg.HostKeyDir, workspace.IdentityDir()), cfg.LegacyAlgorithms)
	return keys, cfg.HostKeyDir, err
}

// apiStopTimeout bounds how long stopping waits for the control API's
// requests in flight, such as a download, to finish.
const apiStopTimeout = 5 * time.Second

// stopAPI stops api accepting requests and waits for those in flight to
// finish, for up to timeout, and then closes any that remain, logging that
// to logger.
func stopAPI(api *http.Server, timeout time.Duration, logger *slog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := api.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	logger.Warn("control API requests still in flight at shutdown; closing them", "timeout", timeout)
	return api.Close()
}

// announcedListener closes taken once Serve has taken it: at its first
// Accept, once the server tracks it, so that an outage closes it, or when
// the server closes it, as it does at once if the run starts with an outage.
type announcedListener struct {
	net.Listener
	once  sync.Once
	taken chan struct{}
}

func (l *announcedListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.taken) })
	return l.Listener.Accept()
}

func (l *announcedListener) Close() error {
	l.once.Do(func() { close(l.taken) })
	return l.Listener.Close()
}

// listen listens on addr, the value of setting, and in the loopback
// profile refuses an address that turns out not to be loopback, as a host
// name could.
func listen(profile config.Profile, setting, addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", setting, err)
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); profile == config.Loopback && (!ok || !tcp.IP.IsLoopback()) {
		ln.Close()
		return nil, fmt.Errorf("%s %q resolved to %v, which is not a loopback address", setting, addr, ln.Addr())
	}
	return ln, nil
}

// printBanner says how to connect to sftpit, serving SFTP on addr and the
// control API on apiAddr, and what it serves: files, or the upstream server
// of cfg, whose host key is upstreamKey.
func printBanner(w io.Writer, addr, apiAddr, files string, upstreamKey ssh.PublicKey, hostKeys []ssh.Signer, hostKeyDir string, cfg *config.Config) {
	fmt.Fprintf(w, "sftpit is serving SFTP on %s\n", addr)
	fmt.Fprintf(w, "  dashboard: http://%s/\n", apiAddr)
	fmt.Fprintf(w, "  API: http://%s/api/\n", apiAddr)
	if cfg.Profile == config.Container {
		fmt.Fprintln(w, "  profile: container (every interface in the container; publish ports on host loopback)")
	}
	if len(cfg.ControlHosts) > 0 {
		fmt.Fprintf(w, "  control hosts: %s\n", strings.Join(cfg.ControlHosts, ", "))
	}
	switch {
	case cfg.Upstream != nil:
		fmt.Fprintf(w, "  passing through to %s as %s (host key %s %s)\n", cfg.Upstream.Address, cfg.Upstream.User, upstreamKey.Type(), ssh.FingerprintSHA256(upstreamKey))
	case cfg.FilesDir != "":
		fmt.Fprintf(w, "  files: %s (kept; resets leave them as they are)\n", files)
	default:
		fmt.Fprintf(w, "  files: %s (temporary; a reset restores the starting files)\n", files)
	}
	if cfg.Scenario != "" {
		fmt.Fprintf(w, "  scenario on: %s\n", cfg.Scenario)
	}
	if cfg.LegacyAlgorithms {
		fmt.Fprintln(w, "  legacy algorithms: on")
	}
	if cfg.SeedDir != "" {
		fmt.Fprintf(w, "  seeded from: %s\n", cfg.SeedDir)
	}
	if readOnly := cfg.Policy.ReadOnly; len(readOnly) > 0 {
		var paths []string
		for _, r := range readOnly {
			if r.Users != nil {
				paths = append(paths, r.PathPrefix+" ("+strings.Join(r.Users, ", ")+")")
			} else {
				paths = append(paths, r.PathPrefix)
			}
		}
		fmt.Fprintf(w, "  read-only: %s\n", strings.Join(paths, ", "))
	}
	if hostKeyDir != "" {
		fmt.Fprintf(w, "  host keys, from %s:\n", hostKeyDir)
	} else {
		fmt.Fprintln(w, "  host keys, new at every start:")
	}
	for _, key := range hostKeys {
		fmt.Fprintf(w, "    %s %s\n", key.PublicKey().Type(), ssh.FingerprintSHA256(key.PublicKey()))
	}
	if cfg.DefaultCredentials {
		fmt.Fprintf(w, "  login: user %q, password %q\n", config.DefaultUser, config.DefaultPassword)
	} else {
		var users []string
		for _, u := range cfg.Users {
			users = append(users, u.Name+" ("+loginMethods(u)+")")
		}
		fmt.Fprintf(w, "  users: %s\n", strings.Join(users, ", "))
	}
	fmt.Fprintln(w, "Press Ctrl+C to stop.")
}

// serverInfo describes the server that serves SFTP on sftpAddr, with its
// files in files or passing sessions through to cfg's upstream, whose host
// key is upstreamKey, as the control API reports it.
func serverInfo(cfg *config.Config, sftpAddr, files string, upstreamKey ssh.PublicKey, hostKeys []ssh.Signer) control.Server {
	s := control.Server{
		SFTPAddress:  sftpAddr,
		Profile:      cfg.Profile.String(),
		ControlHosts: append([]string{}, cfg.ControlHosts...),
		HostKeys:     hostKeysOf(hostKeys),
		Users:        []control.User{},
		ReadOnly:     []control.ReadOnly{},
		Files:        files,
		KeepsFiles:   cfg.FilesDir != "",
	}
	for _, u := range cfg.Users {
		s.Users = append(s.Users, control.User{Name: u.Name, Home: u.Home, Password: u.Password != "", Keys: len(u.AuthorizedKeys)})
	}
	if cfg.DefaultCredentials {
		s.DefaultLogin = &control.Login{User: config.DefaultUser, Password: config.DefaultPassword}
	}
	if up := cfg.Upstream; up != nil {
		s.Upstream = &control.Upstream{Address: up.Address, User: up.User, HostKey: control.HostKey{Type: upstreamKey.Type(), Fingerprint: ssh.FingerprintSHA256(upstreamKey)}}
	}
	for _, r := range cfg.Policy.ReadOnly {
		s.ReadOnly = append(s.ReadOnly, control.ReadOnly{PathPrefix: r.PathPrefix, Users: r.Users})
	}
	return s
}

func hostKeysOf(keys []ssh.Signer) []control.HostKey {
	described := make([]control.HostKey, 0, len(keys))
	for _, key := range keys {
		described = append(described, control.HostKey{Type: key.PublicKey().Type(), Fingerprint: ssh.FingerprintSHA256(key.PublicKey())})
	}
	return described
}

func loginMethods(u sshfront.User) string {
	switch {
	case u.Password != "" && len(u.AuthorizedKeys) > 0:
		return "password or key"
	case u.Password != "":
		return "password"
	}
	return "key"
}

// logLevels are the levels --log-level takes.
var logLevels = []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError}

// userConfigDir is os.UserConfigDir, which tests replace so that they never
// touch the user's own host keys.
var userConfigDir = os.UserConfigDir

// setProfileInputs sets in opts what the profile reads from where sftpit
// runs rather than from the command line: in the container profile, the
// users, homes, keys and mounts the atmoz/sftp image reads, and in the
// others, the user's host key directory. It warns on stderr as
// userHostKeyDir does.
func setProfileInputs(opts *config.Options, command string, stderr io.Writer) {
	opts.UserHostKeyDir = userHostKeyDir(opts.Profile, userConfigDir, command, stderr)
	if opts.Profile != config.Container {
		return
	}
	opts.UsersFile = containerUsersFile
	opts.LegacyUsersFile = containerLegacyUsersFile
	opts.MountedHostKeyDir = containerHostKeyDir
	opts.MountedHomeDir = containerHomeDir
	opts.MountTable = containerMountTable
	opts.UID = os.Geteuid()
}

// userHostKeyDir returns the directory for host keys that no configuration
// places: one per user, since OpenSSH's known_hosts trusts a key for an
// address and port whichever sftpit serves there. A container gets none,
// since its home rarely outlives it or belongs to the user it runs as. It
// warns on stderr when configDir, which finds the user config directory,
// fails.
func userHostKeyDir(profile config.Profile, configDir func() (string, error), command string, stderr io.Writer) string {
	if profile == config.Container {
		return ""
	}
	dir, err := configDir()
	if err != nil {
		fmt.Fprintf(stderr, "sftpit %s: warning: host keys will change at every start: %v\n", command, err)
		return ""
	}
	return filepath.Join(dir, "sftpit", "hostkeys")
}
