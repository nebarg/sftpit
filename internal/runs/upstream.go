package runs

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/sshfront"
)

// ErrNoFiles reports that the runs pass sessions through to another server,
// so they have no files of their own to describe or open.
var ErrNoFiles = errors.New("runs: sessions pass through to another server, so there are no files of sftpit's own")

// Upstream is a server that every session passes through to, in place of
// files of the runs' own.
type Upstream struct {
	// Address names the server in events.
	Address string

	// Open opens a session on the server.
	Open func(ctx context.Context) (io.ReadWriteCloser, error)
}

// upstreamOpener returns an Opener of sessions on u that records an
// UpstreamFailed event with record when u refuses a session, unless its
// client has already gone, or ends one before sftpit does.
func upstreamOpener(u *Upstream, record func(events.Event)) Opener {
	return func(ctx context.Context, conn *sshfront.Conn) (io.ReadWriteCloser, error) {
		failed := func(why string) {
			record(events.Event{Kind: events.UpstreamFailed, Connection: conn.ID(), User: conn.User(), KeyFingerprint: conn.KeyFingerprint(), Error: why})
		}
		backend, err := u.Open(ctx)
		if err != nil {
			if ctx.Err() == nil {
				// The event is for people to read, who need no package name.
				failed(strings.TrimPrefix(err.Error(), "upstream: "))
			}
			return nil, err
		}
		return &upstreamSession{ReadWriteCloser: backend, ended: sync.OnceFunc(func() {
			failed(u.Address + " ended the session")
		})}, nil
	}
}

// upstreamSession is a session on an Upstream that calls ended if the
// server ends it before it is closed. A read that reaches the end, or a
// write that fails, can be first to find that the server has ended it, and
// whichever is first ends the session and closes it.
type upstreamSession struct {
	io.ReadWriteCloser
	closed atomic.Bool
	ended  func()
}

func (s *upstreamSession) Read(p []byte) (int, error) {
	n, err := s.ReadWriteCloser.Read(p)
	if errors.Is(err, io.EOF) && !s.closed.Load() {
		s.ended()
	}
	return n, err
}

func (s *upstreamSession) Write(p []byte) (int, error) {
	n, err := s.ReadWriteCloser.Write(p)
	if err != nil && !s.closed.Load() {
		s.ended()
	}
	return n, err
}

func (s *upstreamSession) Close() error {
	s.closed.Store(true)
	return s.ReadWriteCloser.Close()
}
