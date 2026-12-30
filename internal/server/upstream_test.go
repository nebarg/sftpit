package server

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/testutil"
)

const upstreamAddress = "staging.example.com:22"

// inMemoryUpstream returns an Upstream whose sessions share an in-memory
// file system, and a channel that receives the server's end of each
// session.
func inMemoryUpstream() (*Upstream, <-chan net.Conn) {
	handler := sftp.InMemHandler()
	servers := make(chan net.Conn, 16)
	return &Upstream{Address: upstreamAddress, Open: func(context.Context) (io.ReadWriteCloser, error) {
		client, server := net.Pipe()
		go func() {
			_ = sftp.NewRequestServer(server, handler).Serve()
			server.Close()
		}()
		servers <- server
		return sshChannelPipe{client}, nil
	}}, servers
}

// sshChannelPipe is a net.Pipe end whose reads end with io.EOF once it is
// closed, as an SSH channel's do, rather than io.ErrClosedPipe.
type sshChannelPipe struct{ net.Conn }

func (p sshChannelPipe) Read(b []byte) (int, error) {
	n, err := p.Conn.Read(b)
	if errors.Is(err, io.ErrClosedPipe) {
		err = io.EOF
	}
	return n, err
}

func TestSessionsPassThroughToTheUpstream(t *testing.T) {
	u, _ := inMemoryUpstream()
	srv, addr := startServer(t, Options{Upstream: u})
	writer, _ := dialSFTP(t, addr)
	writeFile(t, writer, "/report.csv", "a,b\n")

	reader, _ := dialSFTP(t, addr)
	if got := readFile(t, reader, "/report.csv"); got != "a,b\n" {
		t.Errorf("another session read %q, want %q", got, "a,b\n")
	}
	if dir := srv.FilesDir(); dir != "" {
		t.Errorf("FilesDir is %q, want none", dir)
	}
	if _, _, err := srv.Files("/", false); !errors.Is(err, ErrNoFiles) {
		t.Errorf("Files returned %v, want ErrNoFiles", err)
	}
	if _, err := srv.OpenFile("/report.csv"); !errors.Is(err, ErrNoFiles) {
		t.Errorf("OpenFile returned %v, want ErrNoFiles", err)
	}

	if _, err := srv.AddFault(config.Fault{Preset: "deletes_fail"}); err != nil {
		t.Fatalf("AddFault: %v", err)
	}
	if err := writer.Remove("/report.csv"); err == nil {
		t.Error("a delete passed through despite the fault")
	}

	if _, err := srv.Reset(t.Context()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	after, _ := dialSFTP(t, addr)
	if got := readFile(t, after, "/report.csv"); got != "a,b\n" {
		t.Errorf("after a reset, read %q, want %q, as a reset leaves the server's files as they are", got, "a,b\n")
	}
}

func TestASessionItsClientEndsIsNotAnUpstreamFailure(t *testing.T) {
	u, _ := inMemoryUpstream()
	srv, addr := startServer(t, Options{Upstream: u})
	conn := dialSSH(t, addr)
	c, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatalf("sftp.NewClient: %v", err)
	}
	if _, err := c.Getwd(); err != nil {
		t.Fatalf("Getwd: %v", err)
	}

	conn.Close()
	awaitEvent(t, srv.Events(), events.Disconnected)
	if slices.ContainsFunc(srv.Events().Events().Events, func(e events.Event) bool { return e.Kind == events.UpstreamFailed }) {
		t.Error("a session its client ended was recorded as an upstream failure")
	}
}

func TestARefusedUpstreamSessionIsRecorded(t *testing.T) {
	refused := errors.New("upstream: log in to " + upstreamAddress + " as deploy: refused")
	srv, addr := startServer(t, Options{Upstream: &Upstream{Address: upstreamAddress, Open: func(context.Context) (io.ReadWriteCloser, error) {
		return nil, refused
	}}})

	if _, err := sftp.NewClient(dialSSH(t, addr)); err == nil {
		t.Error("an SFTP session started though the upstream refused it")
	}
	e := awaitEvent(t, srv.Events(), events.UpstreamFailed)
	if want := "log in to " + upstreamAddress + " as deploy: refused"; e.Error != want || e.User != testUser || e.Connection == 0 {
		t.Errorf("recorded %+v, want %q for %s's connection", e, want, testUser)
	}
}

func TestAnUpstreamThatEndsASessionIsRecorded(t *testing.T) {
	u, servers := inMemoryUpstream()
	srv, addr := startServer(t, Options{Upstream: u})
	c, _ := dialSFTP(t, addr)

	testutil.Receive(t, servers).Close()
	if _, err := c.Stat("/"); err == nil {
		t.Error("a request succeeded after the upstream ended its session")
	}
	e := awaitEvent(t, srv.Events(), events.UpstreamFailed)
	if want := upstreamAddress + " ended the session"; e.Error != want || e.User != testUser {
		t.Errorf("recorded %+v, want %q for %s", e, want, testUser)
	}
}

func TestAnUpstreamThatEndsASessionIsRecordedWhenAWriteFindsItFirst(t *testing.T) {
	srv, addr := startServer(t, Options{Upstream: &Upstream{Address: upstreamAddress, Open: func(context.Context) (io.ReadWriteCloser, error) {
		return newEndedChannel(), nil
	}}})

	if _, err := sftp.NewClient(dialSSH(t, addr)); err == nil {
		t.Error("an SFTP session started though the upstream had ended it")
	}
	e := awaitEvent(t, srv.Events(), events.UpstreamFailed)
	if want := upstreamAddress + " ended the session"; e.Error != want || e.User != testUser {
		t.Errorf("recorded %+v, want %q for %s", e, want, testUser)
	}
}

// endedChannel is an SSH channel that the server has closed, as a writer
// finds it before a reader does: writes fail at once, and reads wait until
// the channel is closed.
type endedChannel struct{ closed chan struct{} }

func newEndedChannel() *endedChannel { return &endedChannel{closed: make(chan struct{})} }

func (c *endedChannel) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}

func (c *endedChannel) Write([]byte) (int, error) { return 0, io.EOF }

func (c *endedChannel) Close() error {
	close(c.closed)
	return nil
}

func TestStartRefusesFilesOfItsOwnWithAnUpstream(t *testing.T) {
	u, _ := inMemoryUpstream()
	for name, opts := range map[string]Options{
		"seed":    {SeedDir: t.TempDir()},
		"files":   {FilesDir: t.TempDir()},
		"folders": {Folders: []config.Folder{{Path: "/incoming"}}},
		"owners":  {Owners: map[string]backend.Owner{testUser: {UID: 1000, GID: 1000}}},
	} {
		t.Run(name, func(t *testing.T) {
			opts.Upstream = u
			opts.SSH = sshfront.Config{HostKeys: []ssh.Signer{newHostKey(t)}, Users: []sshfront.User{{Name: testUser, Password: testPassword}}}
			if srv, err := Start(tempWorkspace(t), opts); err == nil {
				srv.Close()
				t.Error("Start succeeded")
			}
		})
	}
}

func writeFile(t *testing.T, c *sftp.Client, name, content string) {
	t.Helper()
	f, err := c.Create(name)
	if err != nil {
		t.Fatalf("Create(%s): %v", name, err)
	}
	if _, err := f.Write([]byte(content)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func readFile(t *testing.T, c *sftp.Client, name string) string {
	t.Helper()
	f, err := c.Open(name)
	if err != nil {
		t.Fatalf("Open(%s): %v", name, err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}
