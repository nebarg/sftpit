package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/testutil"
)

const (
	testUser     = "test"
	testPassword = "test-password"
	waitTimeout  = testutil.WaitTimeout
)

// newServer starts a server in a new workspace with opts, for testUser, and
// closes it when the test ends. It listens on no port, so a test that dials
// no connection can run in a synctest bubble.
func newServer(t *testing.T, opts Options) *Server {
	t.Helper()
	w := tempWorkspace(t)
	opts.SSH.HostKeys = []ssh.Signer{newHostKey(t)}
	if opts.SSH.Users == nil {
		opts.SSH.Users = []sshfront.User{{Name: testUser, Password: testPassword, Home: "/"}}
	}
	if opts.Limits == (backend.Limits{}) {
		opts.Limits = backend.Limits{MaxFileBytes: 1 << 30, MaxTotalBytes: 1 << 30, MaxFiles: 1000, MaxOpenFiles: 100}
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	srv, err := Start(w, opts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return srv
}

// testScenarios returns the built-in scenarios, and saves scenarios in a
// new directory, for testUser.
func testScenarios(t *testing.T) *config.Scenarios {
	t.Helper()
	s, err := config.NewScenarios(t.TempDir(), nil, []sshfront.User{{Name: testUser, Password: testPassword, Home: "/"}})
	if err != nil {
		t.Fatalf("NewScenarios: %v", err)
	}
	return s
}

// withRules replaces srv's faults with ones that have rules, which need not
// be rules that a config.Fault compiles to.
func withRules(t *testing.T, srv *Server, rules ...faults.Rule) {
	t.Helper()
	next := make([]plainFault, len(rules))
	for i, r := range rules {
		next[i] = plainFault{id: r.ID, rule: r, on: true}
	}
	srv.resetting.Lock()
	defer srv.resetting.Unlock()
	if err := srv.replaceFaults(srv.active(), next); err != nil {
		t.Fatalf("replaceFaults: %v", err)
	}
}

// startServer starts a server as newServer does, listening on a loopback
// port, and returns it and its address.
func startServer(t *testing.T, opts Options) (*Server, string) {
	t.Helper()
	srv := newServer(t, opts)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.SSH().Serve(ln) }()
	// This runs before newServer's cleanup, so the SSH server must close
	// here.
	t.Cleanup(func() {
		srv.SSH().Close()
		if err := <-served; !errors.Is(err, sshfront.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	})
	return srv, ln.Addr().String()
}

// holdSession starts an SFTP session of srv, which listens at addr, that
// outlasts its connection, as none of the proxy's do, so that a reset waits
// for it. It returns a function that lets the session finish, which the
// test's cleanup calls too, before the server is closed.
func holdSession(t *testing.T, srv *Server, addr string) (free func()) {
	t.Helper()
	release := make(chan struct{})
	free = sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	started := make(chan struct{}, 1)
	srv.mu.Lock()
	srv.current.handler = func(context.Context, *sshfront.Conn, io.ReadWriteCloser) error {
		started <- struct{}{}
		<-release
		return nil
	}
	srv.mu.Unlock()
	session, err := dialSSH(t, addr).NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { session.Close() })
	if err := session.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("RequestSubsystem(sftp): %v", err)
	}
	testutil.Receive(t, started)
	return free
}

// newHostKey returns a new Ed25519 host key, which is quicker to make than
// the RSA key that sshfront.LoadOrCreateHostKeys makes too.
func newHostKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// dialSFTP logs in to the server at addr as testUser and starts an SFTP
// session, returning the client and a channel that receives once the
// connection ends.
func dialSFTP(t *testing.T, addr string) (*sftp.Client, <-chan error) {
	t.Helper()
	return dialSFTPAs(t, addr, testUser)
}

// dialSFTPAs is dialSFTP for the user named user, whose password is
// testPassword.
func dialSFTPAs(t *testing.T, addr, user string) (*sftp.Client, <-chan error) {
	t.Helper()
	conn := dialSSHAs(t, addr, user)
	ended := make(chan error, 1)
	go func() { ended <- conn.Wait() }()
	c, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatalf("sftp.NewClient: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c, ended
}

// dialSSH logs in to the server at addr as testUser.
func dialSSH(t *testing.T, addr string) *ssh.Client {
	t.Helper()
	return dialSSHAs(t, addr, testUser)
}

// dialSSHAs logs in to the server at addr as the user named user, whose
// password is testPassword.
func dialSSHAs(t *testing.T, addr, user string) *ssh.Client {
	t.Helper()
	conn, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(testPassword)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         waitTimeout,
	})
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// messages is a slog handler that sends the message of each record to it,
// dropping those that do not fit.
type messages chan string

func (m messages) Enabled(context.Context, slog.Level) bool { return true }

func (m messages) Handle(_ context.Context, r slog.Record) error {
	select {
	case m <- r.Message:
	default:
	}
	return nil
}

func (m messages) WithAttrs([]slog.Attr) slog.Handler { return m }
func (m messages) WithGroup(string) slog.Handler      { return m }

// connectRule is a rule, held, that gives action to every connection as it
// is accepted.
func connectRule(action sftpproxy.Action) faults.Rule {
	return faults.Rule{ID: "held", Match: faults.Match{Operations: []faults.Operation{faults.Connect}}, Action: action}
}

// awaitRefused waits until nothing listens at addr.
func awaitRefused(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return
		}
		conn.Close()
		if time.Now().After(deadline) {
			t.Fatalf("%s still accepts connections", addr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
