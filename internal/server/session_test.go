package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/sshfront"
)

// openSFTPSession starts an SFTP session on conn and returns its client, or
// nil if the session ended before SFTP started, and a function that ends the
// session as OpenSSH's sftp does, by sending EOF, and returns the exit
// status the server sent, if it sent one before closing the channel.
func openSFTPSession(t *testing.T, conn *ssh.Client) (*sftp.Client, func() (status uint32, sent bool)) {
	t.Helper()
	channel, requests, err := conn.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	t.Cleanup(func() { channel.Close() })
	if ok, err := channel.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"})); err != nil || !ok {
		t.Fatalf("subsystem request: ok %v, err %v", ok, err)
	}
	statuses := make(chan uint32, 1)
	go func() {
		defer close(statuses)
		for req := range requests {
			var msg struct{ Status uint32 }
			if req.Type == "exit-status" && ssh.Unmarshal(req.Payload, &msg) == nil {
				statuses <- msg.Status
			}
		}
	}()
	c, err := sftp.NewClientPipe(channel, endWithEOF{channel})
	if err != nil {
		c = nil
	}
	return c, func() (uint32, bool) {
		if c != nil {
			c.Close()
		}
		status, sent := <-statuses
		return status, sent
	}
}

// endWithEOF writes to a channel, and sends EOF on it when closed.
type endWithEOF struct{ ssh.Channel }

func (c endWithEOF) Close() error { return c.CloseWrite() }

func TestASessionTheClientEndsExitsWithStatusZero(t *testing.T) {
	_, addr := startServer(t, Options{})
	c, end := openSFTPSession(t, dialSSH(t, addr))
	if c == nil {
		t.Fatal("the session ended before SFTP started")
	}
	if _, err := c.Getwd(); err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if status, sent := end(); !sent || status != 0 {
		t.Errorf("the session ended with exit status %d (sent: %v), want 0", status, sent)
	}
}

func TestASessionThatFailsExitsWithStatusOne(t *testing.T) {
	srv, addr := startServer(t, Options{SSH: sshfront.Config{Users: []sshfront.User{
		{Name: testUser, Password: testPassword, Home: "/", Root: "/home/" + testUser},
	}}})
	if err := os.RemoveAll(filepath.Join(srv.FilesDir(), "home", testUser)); err != nil {
		t.Fatal(err)
	}
	_, end := openSFTPSession(t, dialSSH(t, addr))
	if status, sent := end(); !sent || status != 1 {
		t.Errorf("the session ended with exit status %d (sent: %v), want 1", status, sent)
	}
}
