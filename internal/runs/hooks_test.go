package runs

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/testutil"
)

func TestFaultsAtConnectEndWithTheHandshake(t *testing.T) {
	tests := []struct {
		name   string
		action sftpproxy.Action
	}{
		{"delay", sftpproxy.Delay{Duration: time.Minute}},
		{"freeze", sftpproxy.Freeze{Limit: time.Minute}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, addr := startManager(t, Options{Server: sshfront.Config{HandshakeTimeout: 300 * time.Millisecond}})
			withRules(t, m, connectRule(tt.action))
			raw, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer raw.Close()
			if err := raw.SetDeadline(time.Now().Add(waitTimeout)); err != nil {
				t.Fatalf("SetDeadline: %v", err)
			}
			if _, err := io.ReadAll(raw); err != nil {
				t.Errorf("the connection was not closed at the handshake timeout: %v", err)
			}
		})
	}
}

func TestShutdownDuringAFreezeIsNoFailure(t *testing.T) {
	logs := make(messages, 64)
	m, addr := startManager(t, Options{Logger: slog.New(logs)})
	withRules(t, m, connectRule(sftpproxy.Freeze{Limit: time.Minute}))
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer raw.Close()
	testutil.ReceiveUntil(t, logs, "injected fault")

	closed := make(chan error, 1)
	go func() { closed <- m.Close() }()
	if err := testutil.Receive(t, closed); err != nil {
		t.Errorf("Close: %v", err)
	}
	for len(logs) > 0 {
		if msg := <-logs; msg == "injecting a fault failed" {
			t.Errorf("closing the frozen connection at shutdown was logged as a failure")
		}
	}
}

func TestRunTimersSkipATimerThatIsNotAnOutage(t *testing.T) {
	srv, err := sshfront.New(sshfront.Config{
		HostKeys: []ssh.Signer{newHostKey(t)},
		Users:    []sshfront.User{{Name: "test", Password: "test"}},
		Handler:  func(context.Context, *sshfront.Conn, io.ReadWriteCloser) error { return nil },
	})
	if err != nil {
		t.Fatalf("sshfront.New: %v", err)
	}
	defer srv.Close()
	logs := make(messages, 8)
	timers := []sftpproxy.Timer{
		{At: time.Now(), Action: sftpproxy.Drop{}, Rule: "drop"},
		{At: time.Now(), Action: sftpproxy.ListenerDown{Duration: time.Minute}, Rule: "outage"},
	}
	run := newRunTimers(srv, slog.New(logs), events.NewRecorder(time.Now(), 10).Record)
	defer run.stop()
	run.arm(timers)
	if _, down := srv.Outage(); !down {
		t.Error("the outage after the skipped timer did not begin")
	}
	testutil.ReceiveUntil(t, logs, "a run's timer is not a listener_down; skipping it")
}

// TestRunTimersStartNoOutageOnceStopped stops a run's timer as it fires,
// many times over, since only a stop that races a firing timer can fall
// between its firing and the outage.
func TestRunTimersStartNoOutageOnceStopped(t *testing.T) {
	srv, err := sshfront.New(sshfront.Config{
		HostKeys: []ssh.Signer{newHostKey(t)},
		Users:    []sshfront.User{{Name: "test", Password: "test"}},
		Handler:  func(context.Context, *sshfront.Conn, io.ReadWriteCloser) error { return nil },
	})
	if err != nil {
		t.Fatalf("sshfront.New: %v", err)
	}
	defer srv.Close()
	logger := slog.New(slog.DiscardHandler)
	moment := &faults.Range[time.Duration]{Min: time.Millisecond, Max: time.Millisecond}
	outage := faults.Rule{ID: "outage", Trigger: &faults.Trigger{Anchor: faults.Run, At: moment}, Action: sftpproxy.ListenerDown{Duration: time.Minute}}
	for attempt := range 300 {
		rules, err := faults.New([]faults.Rule{outage}, 0, faults.Options{Logger: logger})
		if err != nil {
			t.Fatalf("faults.New: %v", err)
		}
		run := newRunTimers(srv, logger, events.NewRecorder(time.Now(), 10).Record)
		run.arm(rules.Timers())
		time.Sleep(time.Until(rules.Timers()[0].At))
		run.stop()
		fired := rules.Rules().Counts["outage"].Fired
		time.Sleep(time.Millisecond)
		if rules.Rules().Counts["outage"].Fired != fired {
			t.Fatalf("attempt %d: the outage fired after stop returned", attempt)
		}
	}
}

func TestRunTimersKeepOnlyTheTimersStillToFire(t *testing.T) {
	srv, err := sshfront.New(sshfront.Config{
		HostKeys: []ssh.Signer{newHostKey(t)},
		Users:    []sshfront.User{{Name: "test", Password: "test"}},
		Handler:  func(context.Context, *sshfront.Conn, io.ReadWriteCloser) error { return nil },
	})
	if err != nil {
		t.Fatalf("sshfront.New: %v", err)
	}
	defer srv.Close()
	run := newRunTimers(srv, slog.New(slog.DiscardHandler), events.NewRecorder(time.Now(), 10).Record)
	defer run.stop()
	pending := func() int {
		run.mu.Lock()
		defer run.mu.Unlock()
		return len(run.pending)
	}

	for range 10 {
		run.arm(nil)
	}
	if n := pending(); n != 0 {
		t.Errorf("after arming no timers, %d are kept, want none", n)
	}
	outage := sftpproxy.ListenerDown{Duration: time.Millisecond}
	run.arm([]sftpproxy.Timer{{At: time.Now().Add(time.Millisecond), Action: outage}, {At: time.Now().Add(time.Hour), Action: outage}})
	if n := pending(); n != 2 {
		t.Errorf("after arming two timers to come, %d are kept, want 2", n)
	}
	deadline := time.Now().Add(waitTimeout)
	for pending() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := pending(); n != 1 {
		t.Errorf("once one timer has fired, %d are kept, want 1", n)
	}
	run.stop()
	if n := pending(); n != 0 {
		t.Errorf("once stopped, %d timers are kept, want none", n)
	}
}
