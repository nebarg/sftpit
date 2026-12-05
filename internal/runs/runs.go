// Package runs serves files through an SSH server of its own, as runs: a
// run lasts from startup or a reset to the next reset, with faults of its
// own. A Manager serves temporary files, restored from a snapshot of the
// seed at each reset, or a host directory as it is, or passes every
// session through to another SFTP server. It resets, and adds, switches
// and removes the current run's faults, turns its scenarios on and off,
// releases its stalls and gives its events and files. Each session passes
// through the proxy, which can inject faults, on its way to the embedded
// backend or the other server, and the connection hooks inject faults as
// clients connect and log in. The workspace is a temporary directory holding the
// temporary files, the seed's snapshot and host keys of its own.
package runs

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sshfront"
)

// Opener opens the backend session that a client's session, on conn,
// passes through to.
type Opener func(ctx context.Context, conn *sshfront.Conn) (io.ReadWriteCloser, error)

// Handler returns an sshfront.Handler that relays each SFTP session
// through sftpproxy to a backend session that open opens for it, failing
// the session if open fails. Each session runs with opts,
// its own connection as opts.Conn, so a Drop or Freeze acts on the client
// that caused it, and the server that accepted the connection as
// opts.Listener. Its faults and timers come from rules, for the user and key
// it logged in with and the time it did, including the timers of rules that
// a change applies during the session, and its stalls and freezes end when
// rules releases them; or they come from opts if rules is nil. The paths
// that policy makes read-only for the user are its opts.ReadOnly. Each
// session logs with the connection's ID and user, as the SSH server does,
// and records its events, if opts.Record is set, with the connection's ID,
// user and key, and the session's number.
func Handler(open Opener, rules *faults.Engine, policy config.Policy, opts sftpproxy.Options) sshfront.Handler {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	var sessions atomic.Uint64
	return func(ctx context.Context, conn *sshfront.Conn, channel io.ReadWriteCloser) error {
		opts := opts
		opts.Conn, opts.Listener = conn, conn.Server()
		opts.ReadOnly = policy.ReadOnlyFor(conn.User())
		opts.Logger = logger.With("conn", conn.ID(), "user", conn.User())
		if record := opts.Record; record != nil {
			session := sessions.Add(1)
			opts.Record = func(e events.Event) {
				e.Connection, e.Session, e.User, e.KeyFingerprint = conn.ID(), session, conn.User(), conn.KeyFingerprint()
				record(e)
			}
		}
		if rules != nil {
			s := rules.Session(faults.Client{User: conn.User(), KeyFingerprint: conn.KeyFingerprint(), Connection: conn.ID(), Authenticated: conn.Authenticated()})
			defer s.End()
			opts.Faults, opts.Timers, opts.MoreTimers, opts.Released = s.Decide, s.Timers(), s.MoreTimers(), rules.Released
		}
		backend, err := open(ctx, conn)
		if err != nil {
			return err
		}
		return sftpproxy.Serve(ctx, channel, backend, opts)
	}
}

// EmbeddedOpener returns an Opener of sessions on embedded, which serves
// the run's files, starting in the user's home directory and confined to
// the user's root if it has one, and giving what it creates to the user's
// owner in owners if it has one.
func EmbeddedOpener(embedded *backend.Embedded, owners map[string]backend.Owner) Opener {
	return func(_ context.Context, conn *sshfront.Conn) (io.ReadWriteCloser, error) {
		var owner *backend.Owner
		if o, ok := owners[conn.User()]; ok {
			owner = &o
		}
		return embedded.Open(conn.Home(), conn.Root(), owner), nil
	}
}
