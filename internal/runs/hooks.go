package runs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sshfront"
)

// connectionHooks returns the sshfront.Hooks that inject rules' faults into
// each connection as it is accepted and as its client logs in: a delay,
// which ends early if the connection does or its rule is removed, a close,
// reset or freeze of the connection, or an outage of the server. A frozen
// connection is closed at its limit, when its rule is removed or rules
// releases its stalls, or when the handshake timeout ends the hook. It logs
// each connection, login, disconnection and fault to logger, and records
// each of them, and the end of each fault's wait, with record.
func connectionHooks(rules *faults.Engine, logger *slog.Logger, record func(events.Event)) sshfront.Hooks {
	return sshfront.Hooks{
		Connect: func(ctx context.Context, conn *sshfront.Conn) {
			logger.Info("connected", "conn", conn.ID(), "remote", conn.RemoteAddr())
			record(events.Event{Kind: events.Connected, Connection: conn.ID(), Remote: conn.RemoteAddr().String()})
			inject(ctx, logger, record, rules, conn, faults.Connect, rules.Connect(faults.Client{Connection: conn.ID()}))
		},
		Authenticate: func(ctx context.Context, conn *sshfront.Conn) {
			attrs := []any{"conn", conn.ID(), "user", conn.User()}
			if fp := conn.KeyFingerprint(); fp != "" {
				attrs = append(attrs, "key", fp)
			}
			logger.Info("logged in", attrs...)
			record(events.Event{Kind: events.Authenticated, Connection: conn.ID(), User: conn.User(), KeyFingerprint: conn.KeyFingerprint(), Client: conn.ClientVersion()})
			client := faults.Client{User: conn.User(), KeyFingerprint: conn.KeyFingerprint(), Connection: conn.ID()}
			inject(ctx, logger, record, rules, conn, faults.Authenticate, rules.Authenticate(client))
		},
		Disconnect: func(conn *sshfront.Conn) {
			attrs := []any{"conn", conn.ID()}
			if conn.User() != "" {
				attrs = append(attrs, "user", conn.User())
			}
			logger.Info("disconnected", attrs...)
			record(events.Event{Kind: events.Disconnected, Connection: conn.ID(), User: conn.User(), KeyFingerprint: conn.KeyFingerprint()})
		},
	}
}

func inject(ctx context.Context, logger *slog.Logger, record func(events.Event), rules *faults.Engine, conn *sshfront.Conn, event faults.Operation, fault sftpproxy.Fault) {
	action := fault.Action
	if action == nil {
		return
	}
	// Taken before the fault is announced, so that a release that follows
	// the announcement ends it.
	released := rules.Released()
	attrs := []any{"conn", conn.ID(), "operation", event}
	if conn.User() != "" {
		attrs = append(attrs, "user", conn.User())
	}
	described := sftpproxy.Describe(action, "")
	attrs = append(attrs, described.Attrs()...)
	logger.Info("injected fault", attrs...)
	injected := events.Event{Kind: events.FaultInjected, Connection: conn.ID(), User: conn.User(), KeyFingerprint: conn.KeyFingerprint(), Request: string(event), Rule: fault.Rule, Fault: described.Fault()}
	record(injected)
	ended := func(reason events.Reason) {
		if reason == events.Canceled || reason == events.Released {
			logger.Info("fault released", attrs...)
		}
		e := injected
		e.Kind, e.Reason, e.Fault = events.FaultEnded, reason, &events.Fault{Type: injected.Fault.Type}
		record(e)
	}
	var err error
	switch a := action.(type) {
	case sftpproxy.Delay:
		ended(wait(ctx, a.Duration, a.Release, nil, events.Elapsed))
	case sftpproxy.Drop:
		if a.Reset {
			err = conn.Reset()
		} else {
			err = conn.Close()
		}
	case sftpproxy.Freeze:
		conn.Freeze()
		ended(wait(ctx, a.Limit, a.Release, released, events.AtLimit))
		err = conn.Close()
	case sftpproxy.ListenerDown:
		conn.Server().Down(a.Duration, a.CloseExisting)
	}
	// A connection that is already closed, by the server shutting down for
	// one, needs closing no more.
	if err != nil && !errors.Is(err, net.ErrClosed) {
		logger.Warn("injecting a fault failed", append(attrs, "err", err)...)
	}
}

// runTimers takes a server down at the moments of a run's timers, the
// ListenerDowns of its rules, whatever the run's sessions are doing then,
// until stop is called. It keeps only the timers still to fire. Its methods
// are safe for concurrent use.
type runTimers struct {
	srv    *sshfront.Server
	logger *slog.Logger
	record func(events.Event)

	mu      sync.Mutex
	stopped bool
	pending map[*time.Timer]struct{}
}

// newRunTimers returns timers that take srv down, logging each outage to
// logger and recording it with record.
func newRunTimers(srv *sshfront.Server, logger *slog.Logger, record func(events.Event)) *runTimers {
	return &runTimers{srv: srv, logger: logger, record: record, pending: make(map[*time.Timer]struct{})}
}

// arm takes the server down at the moments of timers. A moment that has
// already come, such as the start of the run, takes it down before arm
// returns. Once stop has been called, arm does nothing.
func (r *runTimers) arm(timers []sftpproxy.Timer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return
	}
	for _, t := range timers {
		down, ok := t.Action.(sftpproxy.ListenerDown)
		switch {
		case !ok:
			r.logger.Error("a run's timer is not a listener_down; skipping it", "rule", t.Rule, "action", fmt.Sprintf("%T", t.Action))
		case time.Until(t.At) > 0:
			var timer *time.Timer
			timer = time.AfterFunc(time.Until(t.At), func() {
				r.mu.Lock()
				defer r.mu.Unlock()
				delete(r.pending, timer)
				r.fire(t, down)
			})
			r.pending[timer] = struct{}{}
		default:
			r.fire(t, down)
		}
	}
}

// fire takes the server down as t says, unless the timers have stopped or
// t's rule declines. r.mu must be held.
func (r *runTimers) fire(t sftpproxy.Timer, down sftpproxy.ListenerDown) {
	if r.stopped || (t.Reserve != nil && !t.Reserve()) {
		return
	}
	described := sftpproxy.Describe(down, "timer")
	r.logger.Info("injected fault", described.Attrs()...)
	r.record(events.Event{Kind: events.FaultInjected, Rule: t.Rule, Fault: described.Fault()})
	r.srv.Down(down.Duration, down.CloseExisting)
}

// stop stops the timers still to fire. Once it has returned, no outage
// begins.
func (r *runTimers) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	for timer := range r.pending {
		timer.Stop()
	}
	clear(r.pending)
}

// wait waits for d, or until ctx is done or release or stalls is closed,
// and returns why it ended: atLimit once d has passed, events.Canceled for
// release, which closes when a rule is removed, events.Released for stalls,
// or events.SessionEnded for ctx.
func wait(ctx context.Context, d time.Duration, release, stalls <-chan struct{}, atLimit events.Reason) events.Reason {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return atLimit
	case <-ctx.Done():
		return events.SessionEnded
	case <-release:
		return events.Canceled
	case <-stalls:
		return events.Released
	}
}
