package sshfront_test

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/testutil"
)

// openMaxSFTPClients opens sshfront.MaxSessions sftp sessions on client.
func openMaxSFTPClients(t *testing.T, client *ssh.Client) []*sftp.Client {
	t.Helper()
	clients := make([]*sftp.Client, sshfront.MaxSessions)
	for i := range clients {
		c, err := sftp.NewClient(client)
		if err != nil {
			t.Fatalf("sftp session %d of %d: %v", i+1, len(clients), err)
		}
		t.Cleanup(func() { c.Close() })
		clients[i] = c
	}
	return clients
}

func assertResourceShortage(t *testing.T, err error) {
	t.Helper()
	var open *ssh.OpenChannelError
	if !errors.As(err, &open) || open.Reason != ssh.ResourceShortage {
		t.Fatalf("opening a channel = %v, want ResourceShortage", err)
	}
}

func TestConnLimitsOpenSessions(t *testing.T) {
	logs := make(messages, 64)
	addr, _ := startServer(t, sshfront.Config{Logger: slog.New(logs)})
	client := mustDial(t, addr, "test", ssh.Password(testPassword))
	clients := openMaxSFTPClients(t, client)

	_, err := client.NewSession()
	assertResourceShortage(t, err)
	var open *ssh.OpenChannelError
	if errors.As(err, &open) && open.Message != "too many sessions open on this connection" {
		t.Errorf("refusal message = %q", open.Message)
	}
	testutil.ReceiveUntil(t, logs, "INFO rejecting session channel: too many open")
	for i, c := range clients {
		if _, err := c.ReadDir("/"); err != nil {
			t.Errorf("session %d after the refusal: %v", i+1, err)
		}
	}

	if err := clients[0].Close(); err != nil {
		t.Fatalf("closing a session: %v", err)
	}
	replacement := openSFTPEventually(t, client)
	if _, err := replacement.ReadDir("/"); err != nil {
		t.Errorf("the session that took the free place: %v", err)
	}
}

// openSFTPEventually opens an sftp session, retrying while the server has
// not yet noticed that a channel has closed.
func openSFTPEventually(t *testing.T, client *ssh.Client) *sftp.Client {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for {
		c, err := sftp.NewClient(client)
		if err == nil {
			t.Cleanup(func() { c.Close() })
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("no session was accepted after one closed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConnSessionsOpenedInSequenceAreNotLimited(t *testing.T) {
	addr, _ := startServer(t, sshfront.Config{})
	client := mustDial(t, addr, "test", ssh.Password(testPassword))

	for i := range 3 * sshfront.MaxSessions {
		c := openSFTPEventually(t, client)
		if _, err := c.ReadDir("/"); err != nil {
			t.Fatalf("session %d: %v", i+1, err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("closing session %d: %v", i+1, err)
		}
	}
}

func TestConnSessionLimitIgnoresOtherChannelTypes(t *testing.T) {
	addr, _ := startServer(t, sshfront.Config{})
	client := mustDial(t, addr, "test", ssh.Password(testPassword))

	for range 2 * sshfront.MaxSessions {
		_, _, err := client.OpenChannel("direct-tcpip", nil)
		var open *ssh.OpenChannelError
		if !errors.As(err, &open) || open.Reason != ssh.UnknownChannelType {
			t.Fatalf("opening a direct-tcpip channel = %v, want UnknownChannelType", err)
		}
	}
	openMaxSFTPClients(t, client)
}

func TestAClientsStderrDoesNotStallItsSession(t *testing.T) {
	addr, _ := startServer(t, sshfront.Config{})
	client := mustDial(t, addr, "test", ssh.Password(testPassword))
	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	t.Cleanup(func() { channel.Close() })
	go ssh.DiscardRequests(requests)
	if ok, err := channel.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"})); err != nil || !ok {
		t.Fatalf("subsystem request = %v, %v; want it accepted", ok, err)
	}
	c, err := sftp.NewClientPipe(channel, channel)
	if err != nil {
		t.Fatalf("NewClientPipe: %v", err)
	}
	t.Cleanup(func() { c.Close() })

	// Twice a channel's window.
	written := make(chan error, 1)
	go func() {
		_, err := channel.Stderr().Write(make([]byte, 4<<20))
		written <- err
	}()
	select {
	case err := <-written:
		if err != nil {
			t.Fatalf("writing to stderr: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("writing 4 MiB to stderr did not finish; the server does not read it")
	}
	listed := make(chan error, 1)
	go func() {
		_, err := c.ReadDir("/")
		listed <- err
	}()
	select {
	case err := <-listed:
		if err != nil {
			t.Errorf("ReadDir after writing to stderr: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadDir after writing to stderr did not return")
	}
}

func TestSessionLimitIsPerConnection(t *testing.T) {
	addr, _ := startServer(t, sshfront.Config{})
	first := mustDial(t, addr, "test", ssh.Password(testPassword))
	openMaxSFTPClients(t, first)

	second := mustDial(t, addr, "test", ssh.Password(testPassword))
	openMaxSFTPClients(t, second)
}
