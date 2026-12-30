// Package server is sftpit's SFTP server: an SSH server whose sessions each
// pass through a proxy, which can inject faults, on their way to the embedded
// backend or to another SFTP server, and whose hooks inject faults as clients
// connect and log in. A Server serves temporary files, restored from a
// snapshot of the seed at each reset, or a host directory as it is, or passes
// every session through to the other server. Its methods reset it, change its
// faults, turn scenarios on and off, release stalls, and give its events and
// files. The workspace is a temporary directory holding the temporary files,
// the seed's snapshot and host keys of its own.
package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"sync"
	"time"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sshfront"
)

// maxEvents bounds the events kept since the server started or was last reset.
const maxEvents = 10000

// Options configure a Server.
type Options struct {
	// SSH configures the SSH server that clients connect to. Start sets its
	// Handler and Hooks, and each user's home directory is made at startup
	// and at every reset.
	SSH sshfront.Config

	// SeedDir is the host directory whose files the server starts with, and
	// has again after each reset, or "" for none.
	SeedDir string

	// FilesDir is a host directory served as the files, which resets leave
	// as they are, or "" for files of the workspace's, which each reset
	// deletes before restoring the seed. It cannot be set along with
	// SeedDir.
	FilesDir string

	// Folders are folders to make at startup and at every reset, along with
	// any of their parents that are missing.
	Folders []config.Folder

	// Owners are the owners of what each user creates, by name. A user
	// without one leaves what it creates to the user sftpit runs as.
	Owners map[string]backend.Owner

	// Limits bound the files and the handles open on them.
	Limits backend.Limits

	// ReplyOrder is the order in which each session's replies reach its
	// client.
	ReplyOrder sftpproxy.ReplyOrder

	// Policy is what clients may do, whatever faults are injected.
	Policy config.Policy

	// Scenarios are the scenarios that can be turned on.
	Scenarios *config.Scenarios

	// Scenario names the scenario turned on at startup, or is "" for none.
	Scenario string

	// Upstream, if set, is the server that every session passes through
	// to, so there are no files of sftpit's own. It cannot be set along
	// with SeedDir, FilesDir, Folders or Owners, and Limits do not apply.
	Upstream *Upstream

	// Logger receives what the server logs. Nil means slog.Default().
	Logger *slog.Logger
}

// Server is an SFTP server that can inject faults, and that a reset clears
// of its connections, faults and events, restoring its files. Its methods are
// safe for concurrent use.
type Server struct {
	workspace *Workspace
	files     string
	fixtures  *fixtureSnapshot
	opts      Options
	logger    *slog.Logger
	ssh       *sshfront.Server

	// resetting serialises each reset, each change of the faults, so that
	// none takes the server down for an epoch that a reset is ending, and
	// Close. It is held for the whole of a reset, so nothing that only reads
	// takes it. It guards epoch.lastFault, and closed, which Close sets so
	// that nothing resets the server or changes its faults after it.
	resetting sync.Mutex
	closed    bool

	// scenarioFiles serialises reading the saved scenarios with saving and
	// deleting them, along with the change each makes to the faults, so that
	// a list of the scenarios is of one moment. Code that holds resetting too
	// takes it after resetting.
	scenarioFiles sync.Mutex

	// mu guards current, inReset and failed, and epoch.faults and
	// epoch.faultNames, which change along with epoch.rules under it, so
	// that code holding mu sees the faults and the counts of their rules as
	// of one moment. It is held only briefly. current and epoch.faults also
	// change only while resetting is held, so code holding resetting reads
	// them without mu.
	mu      sync.Mutex
	current *epoch
	// inReset is set while a reset is under way, and failed once one has
	// failed, until another succeeds.
	inReset bool
	failed  error
}

// epoch is the part of a Server that a reset replaces, which lasts from
// startup or a reset to the next reset. A reset ends every connection first,
// so each is served by one epoch throughout.
type epoch struct {
	started time.Time
	// root is the files that clients see, or nil if sessions pass through to
	// Options.Upstream.
	root    *os.Root
	rules   *faults.Engine
	events  *events.Recorder
	handler sshfront.Handler
	hooks   sshfront.Hooks

	// faults are the faults added in plain terms, in the order added. A
	// change replaces the slice, never its elements, since readers keep it
	// once mu is released. lastFault numbers them.
	faults    []plainFault
	lastFault int

	// faultNames are the names of every fault added, by ID, including those
	// since removed, so that activity on them keeps their names. They change
	// under mu, with faults.
	faultNames map[string]string
}

// closeFiles closes the epoch's files, if it has any.
func (e *epoch) closeFiles() error {
	if e.root == nil {
		return nil
	}
	return e.root.Close()
}

// Start snapshots the seed in the workspace w and returns a Server of the
// files in opts.FilesDir, or of the workspace's restored from the snapshot.
// The caller serves the Server's SSH on its listeners, and closes the Server
// to stop.
func Start(w *Workspace, opts Options) (*Server, error) {
	if opts.FilesDir != "" && opts.SeedDir != "" {
		return nil, errors.New("server: a seed cannot be restored into the files directory, which is served as it is")
	}
	if opts.Upstream != nil && (opts.SeedDir != "" || opts.FilesDir != "" || len(opts.Folders) > 0 || len(opts.Owners) > 0) {
		return nil, errors.New("server: sessions that pass through to another server have no files of sftpit's own to seed, keep, make folders in or give owners")
	}
	logger := cmp.Or(opts.Logger, slog.Default())
	fixtures, err := w.snapshotSeed(opts.SeedDir)
	if err != nil {
		return nil, err
	}
	s := &Server{workspace: w, fixtures: fixtures, opts: opts, logger: logger}
	if opts.Upstream == nil {
		s.files = cmp.Or(opts.FilesDir, w.FilesDir())
	}
	cfg := opts.SSH
	cfg.Handler, cfg.Hooks = s.handle, s.hooks()
	cfg.Logger = cmp.Or(cfg.Logger, logger)
	if s.ssh, err = sshfront.New(cfg); err != nil {
		return nil, err
	}
	if s.current, err = s.begin(); err != nil {
		return nil, err
	}
	if opts.Scenario != "" {
		if _, err := s.SwitchScenario(opts.Scenario, true); err != nil {
			return nil, errors.Join(err, s.Close())
		}
	}
	return s, nil
}

// SSH returns the SSH server that clients connect to.
func (s *Server) SSH() *sshfront.Server { return s.ssh }

// FilesDir returns the directory of the files that clients see, or "" if
// sessions pass through to Options.Upstream.
func (s *Server) FilesDir() string { return s.files }

// Close stops the SSH server, as sshfront.Server.Close does, and closes the
// files.
func (s *Server) Close() error {
	// Closing the server first ends a reset that waits for sessions.
	err := s.ssh.Close()
	s.resetting.Lock()
	defer s.resetting.Unlock()
	s.closed = true
	if closeErr := s.current.closeFiles(); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("server: close the files: %w", closeErr))
	}
	return err
}

// Reset ends every connection, removes every fault and event, and restores
// the starting files. It first closes admission and ends the connections, as
// sshfront.Server.Pause does, and waits until every session has finished, so
// that no client can still change the files, or until ctx is done. The
// workspace's files are then deleted and restored from the seed snapshot,
// unless the server serves Options.FilesDir, which it leaves as it is. Reset
// returns the server's status, as Status gives it, before another reset can
// start. If anything fails once admission is closed, admission stays closed
// and Status reports the server unavailable until a reset succeeds. A reset
// that begins after Close has been called, or that is still waiting for
// sessions when it is called, fails with an error wrapping
// sshfront.ErrServerClosed.
func (s *Server) Reset(ctx context.Context) (Status, error) {
	s.resetting.Lock()
	defer s.resetting.Unlock()
	if s.closed {
		return Status{}, fmt.Errorf("server: reset: %w", sshfront.ErrServerClosed)
	}
	current := s.active()

	s.mu.Lock()
	s.inReset = true
	s.mu.Unlock()
	next, err := s.restart(ctx)
	s.mu.Lock()
	s.inReset = false
	if err != nil {
		s.failed = err
	} else {
		s.current, s.failed = next, nil
	}
	s.mu.Unlock()
	if err != nil {
		// A server closed under the reset is shutting down, not failing.
		if !errors.Is(err, sshfront.ErrServerClosed) {
			s.logger.Error("reset failed; admission stays closed until a reset succeeds", "err", err)
		}
		return Status{}, err
	}

	if err := current.closeFiles(); err != nil {
		s.logger.Warn("could not close the files from before the reset", "err", err)
	}
	s.ssh.Resume()
	s.logger.Info("reset")
	return s.Status(), nil
}

// Rules returns the rules of the faults that are on.
func (s *Server) Rules() faults.RuleSet {
	return s.active().rules.Rules()
}

// releaseWait is the longest ReleaseStalls waits for what it released.
const releaseWait = time.Second

// ReleaseStalls releases the stalls and freezes in progress, as
// faults.Engine.ReleaseStalls does, and returns once they have recorded their
// ends, or after a second, so that Status no longer counts them. Those that
// begin later are not waited for.
func (s *Server) ReleaseStalls() {
	current := s.active()
	held := current.events.Mark(events.StallFault, events.FreezeConnectionFault)
	current.rules.ReleaseStalls()
	ctx, cancel := context.WithTimeout(context.Background(), releaseWait)
	defer cancel()
	if err := current.events.AwaitEnds(ctx, held); err != nil {
		s.logger.Warn("released holds have not ended", "waited", releaseWait)
	}
}

// Events returns the events since the server started or was last reset.
func (s *Server) Events() *events.Recorder {
	return s.active().events
}

// restart ends every connection, and begins the next epoch once every session
// has finished, with the workspace's files deleted if the server serves them.
func (s *Server) restart(ctx context.Context) (*epoch, error) {
	if err := s.ssh.Pause(ctx); err != nil {
		return nil, fmt.Errorf("server: wait for the sessions to finish: %w", err)
	}
	if s.opts.FilesDir == "" && s.opts.Upstream == nil {
		if err := s.workspace.clearFiles(); err != nil {
			return nil, err
		}
	}
	return s.begin()
}

// State says whether clients can reach the server.
type State string

const (
	// StateUp is a server that admits clients.
	StateUp State = "up"
	// StateDown is a server that is down for an outage.
	StateDown State = "down"
	// StateResetting is a server whose reset is under way.
	StateResetting State = "resetting"
	// StateUnavailable is a server that a failed reset has left without
	// admission.
	StateUnavailable State = "unavailable"
)

// Status describes a Server at one moment.
type Status struct {
	// Started is when the server started or was last reset.
	Started time.Time
	State   State

	// DownUntil is when an outage ends, in StateDown.
	DownUntil time.Time

	// Err is why the last reset failed, in StateUnavailable.
	Err error

	// Stalled counts the requests or replies that stalls hold now, and
	// Frozen the connections that freezes hold.
	Stalled, Frozen int
}

// Status describes the server now.
func (s *Server) Status() Status {
	s.mu.Lock()
	status := Status{Started: s.current.started, State: StateUp}
	status.Stalled, status.Frozen = s.current.events.Waiting(events.StallFault), s.current.events.Waiting(events.FreezeConnectionFault)
	switch {
	case s.inReset:
		status.State = StateResetting
	case s.failed != nil:
		status.State, status.Err = StateUnavailable, s.failed
	}
	s.mu.Unlock()
	if status.State == StateUp {
		if until, down := s.ssh.Outage(); down {
			status.State, status.DownUntil = StateDown, until
		}
	}
	return status
}

// begin returns a new epoch, with no faults, passing sessions through to
// Options.Upstream if it is set, or else serving files with the seed
// snapshot restored into the workspace's files if it serves them, and a
// home directory for each user and the folders made in it.
func (s *Server) begin() (*epoch, error) {
	started := time.Now().UTC()
	rec := events.NewRecorder(started, maxEvents)
	rules := faults.New(s.logger)
	next := &epoch{
		started:    started,
		rules:      rules,
		events:     rec,
		hooks:      connectionHooks(rules, s.logger, rec.Record),
		faultNames: make(map[string]string),
	}
	var open Opener
	if s.opts.Upstream != nil {
		open = upstreamOpener(s.opts.Upstream, rec.Record)
	} else {
		var err error
		if next.root, open, err = s.prepareFiles(); err != nil {
			return nil, err
		}
	}
	next.handler = Handler(open, rules, s.opts.Policy, sftpproxy.Options{ReplyOrder: s.opts.ReplyOrder, Logger: s.logger, Record: rec.Record})
	return next, nil
}

// prepareFiles opens the files that clients see, with the seed snapshot
// restored into them if there is one, and a home directory for each user and
// the folders made in them, and returns them and an Opener of sessions on
// them.
func (s *Server) prepareFiles() (_ *os.Root, _ Opener, err error) {
	root, err := os.OpenRoot(s.files)
	if err != nil {
		return nil, nil, fmt.Errorf("server: open the files: %w", err)
	}
	defer func() {
		if err != nil {
			root.Close()
		}
	}()
	embedded, err := backend.New(root, backend.Options{Limits: s.opts.Limits, Logger: s.logger})
	if err != nil {
		return nil, nil, err
	}
	if s.fixtures != nil {
		if err := s.fixtures.restore(embedded); err != nil {
			return nil, nil, err
		}
	}
	for _, u := range s.opts.SSH.Users {
		home := path.Join(u.Root, u.Home)
		if err := embedded.MkdirAll(home, nil); err != nil {
			return nil, nil, fmt.Errorf("server: create home %s for %s: %w", home, u.Name, err)
		}
	}
	for _, folder := range s.opts.Folders {
		if err := embedded.MkdirAll(folder.Path, folder.Owner); err != nil {
			return nil, nil, fmt.Errorf("server: create folder %s: %w", folder.Path, err)
		}
	}
	return root, EmbeddedOpener(embedded, s.opts.Owners), nil
}

// active returns the current epoch.
func (s *Server) active() *epoch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

// handle serves a session of the current epoch.
func (s *Server) handle(ctx context.Context, conn *sshfront.Conn, channel io.ReadWriteCloser) error {
	return s.active().handler(ctx, conn, channel)
}

// hooks returns hooks that call the current epoch's.
func (s *Server) hooks() sshfront.Hooks {
	return sshfront.Hooks{
		Connect: func(ctx context.Context, conn *sshfront.Conn) {
			s.active().hooks.Connect(ctx, conn)
		},
		Authenticate: func(ctx context.Context, conn *sshfront.Conn) {
			s.active().hooks.Authenticate(ctx, conn)
		},
		Disconnect: func(conn *sshfront.Conn) {
			s.active().hooks.Disconnect(conn)
		},
	}
}
