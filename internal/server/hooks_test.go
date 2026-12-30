package server

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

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
			srv, addr := startServer(t, Options{SSH: sshfront.Config{HandshakeTimeout: 300 * time.Millisecond}})
			withRules(t, srv, connectRule(tt.action))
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
	srv, addr := startServer(t, Options{Logger: slog.New(logs)})
	withRules(t, srv, connectRule(sftpproxy.Freeze{Limit: time.Minute}))
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer raw.Close()
	testutil.ReceiveUntil(t, logs, "injected fault")

	closed := make(chan error, 1)
	go func() { closed <- srv.Close() }()
	if err := testutil.Receive(t, closed); err != nil {
		t.Errorf("Close: %v", err)
	}
	for len(logs) > 0 {
		if msg := <-logs; msg == "injecting a fault failed" {
			t.Errorf("closing the frozen connection at shutdown was logged as a failure")
		}
	}
}
