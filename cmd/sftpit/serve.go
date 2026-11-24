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
)

const serveUsage = `Usage: sftpit serve [flags] [user...]

Runs an SFTP server on a loopback address, or in a container on every
interface, until interrupted, with a control API over HTTP that reports on
the current run and resets it. Files live in a temporary workspace that is
deleted when sftpit stops, unless --data-dir names one to keep.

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
                       connect otherwise
  --seed-dir DIR       start every run with a copy of the files under DIR,
                       as they are at startup
  --data-dir DIR       keep the workspace in DIR, with its host keys and its
                       last five runs; DIR must be empty or a workspace
  --env-file FILE      also read secrets from FILE; may be repeated, and
                       later files override earlier ones
  --ready-file FILE    once listening, write the addresses, workspace and
                       host-key fingerprints to FILE as JSON, for a test
                       harness; FILE is removed at exit
  --log-level LEVEL    log at LEVEL: debug, which adds every SFTP request,
                       info (the default), warn or error

Users can be given after the flags, each as name:password or
name:password:uid:gid:folder,folder, the form the atmoz/sftp image takes.
Each of these users has a home of their own, /home/name in the run's
files, which they see as /, and cannot reach other users' files. The
folders are made in it at the start of every run. The SFTP_USERS
environment variable lists users in the same form, separated by spaces,
and so does /etc/sftp/users.conf in the container profile, one to a line,
or /etc/sftp-users.conf if only that exists. A user given more than once
is added only the first time. In the container profile the keys in the
files in /home/name/.ssh/keys are that user's login keys, and the password
may be left empty, or left out in the variable and the files.

When folders are mounted in /home in the container profile, every run
serves /home itself rather than files of its own, so resets leave the
files as they are, a home is /name in the run's files, and what each user
creates belongs to their uid and gid, as it would with the atmoz/sftp
image. --seed-dir cannot be used then.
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
	flags.BoolVar(&opts.LegacyAlgorithms, "legacy-algorithms", false, "")
	flags.StringVar(&opts.SeedDir, "seed-dir", "", "")
	flags.StringVar(&opts.DataDir, "data-dir", "", "")
	flags.StringVar(&opts.Scenario, "scenario", "", "")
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
	// An argument that is not a user is a mistake, such as a flag after
	// the users, which the flags no longer cover.
	if stray := slices.DeleteFunc(slices.Clone(flags.Args()), func(arg string) bool { return strings.Contains(arg, ":") }); len(stray) > 0 {
		fmt.Fprintf(stderr, "sftpit serve: unexpected arguments %q\n", stray)
		return exitUsage
	}
	opts.Users = flags.Args()
	if opts.Profile == config.Container {
		opts.UsersFile = containerUsersFile
		opts.LegacyUsersFile = containerLegacyUsersFile
		opts.MountedHostKeyDir = containerHostKeyDir
		opts.MountedHomeDir = containerHomeDir
		opts.MountTable = containerMountTable
		opts.UID = os.Geteuid()
	}
	if readyPath != "" {
		if err := prepareReadyFile(readyPath); err != nil {
			fmt.Fprintf(stderr, "sftpit serve: --ready-file: %v\n", err)
			return exitUsage
		}
	}

	opts.UserHostKeyDir = userHostKeyDir(opts.Profile, userConfigDir, "serve", stderr)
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
		if errors.Is(err, backend.ErrUnsupportedFile) || errors.Is(err, backend.ErrLimit) ||
			errors.Is(err, runs.ErrSeedOverlapsWorkspace) || errors.Is(err, runs.ErrNotWorkspace) {
			return exitUsage
		}
		return exitFailure
	}
	return exitOK
}

// runServer serves SFTP from runs in the configured workspace, or in a
// temporary one, and the control API, until ctx is cancelled, then shuts
// down and deletes a temporary workspace. If readyPath is set, it writes
// the ready file there once it serves, and removes it as it shuts down.
func runServer(ctx context.Context, cfg *config.Config, readyPath string, logLevel slog.Level, stdout, stderr io.Writer) (err error) {
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: logLevel}))

	// Listening first makes a busy port fail before the workspace changes.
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

	workspace, err := openWorkspace(cfg.DataDir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, workspace.Close()) }()
	hostKeys, hostKeyDir, err := openHostKeys(cfg, workspace)
	if err != nil {
		return err
	}
	manager, err := runs.Start(workspace, runs.Options{
		Server:     sshfront.Config{HostKeys: hostKeys, Users: cfg.Users, LegacyAlgorithms: cfg.LegacyAlgorithms, Logger: logger},
		SeedDir:    cfg.SeedDir,
		FilesDir:   cfg.HomeDir,
		Folders:    cfg.Folders,
		Owners:     cfg.Owners,
		Limits:     cfg.Limits,
		ReplyOrder: cfg.ReplyOrder,
		Policy:     cfg.Policy,
		Scenarios:  cfg.Scenarios,
		Scenario:   cfg.Scenario,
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
		Handler:           control.Handler(manager, control.Options{Hosts: cfg.ControlHosts, Server: serverInfo(cfg, sftpLn.Addr().String(), workspace.Dir(), hostKeys)}),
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
		ready := newReadyFile(sftpLn.Addr().String(), httpLn.Addr().String(), workspace.Dir(), hostKeys)
		err = writeReadyFile(readyPath, ready)
	}
	if err == nil {
		printBanner(stdout, sftpLn.Addr().String(), httpLn.Addr().String(), workspace, manager.Status().Run, hostKeys, hostKeyDir, cfg)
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

func openWorkspace(dataDir string) (*runs.Workspace, error) {
	if dataDir == "" {
		return runs.TempWorkspace()
	}
	return runs.OpenWorkspace(dataDir)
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

func printBanner(w io.Writer, addr, apiAddr string, workspace *runs.Workspace, run runs.Run, hostKeys []ssh.Signer, hostKeyDir string, cfg *config.Config) {
	fmt.Fprintf(w, "sftpit is serving SFTP on %s\n", addr)
	fmt.Fprintf(w, "  dashboard: http://%s/\n", apiAddr)
	fmt.Fprintf(w, "  API: http://%s/api/\n", apiAddr)
	if cfg.Profile == config.Container {
		fmt.Fprintln(w, "  profile: container (every interface in the container; publish ports on host loopback)")
	}
	if len(cfg.ControlHosts) > 0 {
		fmt.Fprintf(w, "  control hosts: %s\n", strings.Join(cfg.ControlHosts, ", "))
	}
	if workspace.Temporary() {
		fmt.Fprintf(w, "  workspace: %s (deleted when sftpit stops)\n", workspace.Dir())
	} else {
		fmt.Fprintf(w, "  workspace: %s (kept, with its last five runs)\n", workspace.Dir())
	}
	if cfg.HomeDir != "" {
		fmt.Fprintf(w, "  files: %s, which resets leave as they are, since folders are mounted in it\n", cfg.HomeDir)
	}
	fmt.Fprintf(w, "  run: %s\n", run.ID)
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
	switch {
	case hostKeyDir != "":
		fmt.Fprintf(w, "  host keys, from %s:\n", hostKeyDir)
	case workspace.Temporary():
		fmt.Fprintln(w, "  host keys, new at every start:")
	default:
		fmt.Fprintln(w, "  host keys, from the workspace:")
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

// serverInfo describes the server that serves SFTP on sftpAddr, from the
// workspace dir, as the control API reports it.
func serverInfo(cfg *config.Config, sftpAddr, dir string, hostKeys []ssh.Signer) control.Server {
	s := control.Server{
		SFTPAddress:  sftpAddr,
		Profile:      cfg.Profile.String(),
		ControlHosts: append([]string{}, cfg.ControlHosts...),
		HostKeys:     hostKeysOf(hostKeys),
		Users:        []control.User{},
		ReadOnly:     []control.ReadOnly{},
		Workspace:    dir,
		KeepsFiles:   cfg.HomeDir != "",
	}
	for _, u := range cfg.Users {
		s.Users = append(s.Users, control.User{Name: u.Name, Home: u.Home, Password: u.Password != "", Keys: len(u.AuthorizedKeys)})
	}
	if cfg.DefaultCredentials {
		s.DefaultLogin = &control.Login{User: config.DefaultUser, Password: config.DefaultPassword}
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
