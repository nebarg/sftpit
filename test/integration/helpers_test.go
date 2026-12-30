// Package integration runs independent SFTP clients against sftpit over real
// TCP and SSH connections. Each transparency test runs one workload directly
// against the embedded backend and again through the proxy, and requires the
// same client-visible outcomes and the same resulting files.
package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/pkg/sftp"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/server"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
	"github.com/nebarg/sftpit/internal/sshfront"
)

const (
	testUser      = "test"
	testPassword  = "test-password"
	clientTimeout = 2 * time.Minute
)

var (
	hostKeys     []ssh.Signer
	clientKey    ed25519.PrivateKey
	clientSigner ssh.Signer
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sftpit-integration-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := 1
	hostKeys, err = sshfront.LoadOrCreateHostKeys(dir, false)
	if err == nil {
		_, clientKey, err = ed25519.GenerateKey(rand.Reader)
	}
	if err == nil {
		clientSigner, err = ssh.NewSignerFromKey(clientKey)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	} else {
		code = m.Run()
	}
	os.RemoveAll(dir)
	os.Exit(code)
}

// route is how a server hands each SFTP session to the embedded backend.
type route string

const (
	direct  route = "direct"
	proxied route = "proxied"
)

var routes = []route{direct, proxied}

// testServer is an SFTP server for one test, which starts with no files.
type testServer struct {
	addr  string
	port  string
	files string

	// sftpit is the server as sftpit serve runs it, or nil if the test wires
	// its sessions by hand, and wait waits for the sessions it has started to
	// finish.
	sftpit *server.Server
	wait   func()
}

// path returns where the server stores the file at the virtual path name.
func (s *testServer) path(name string) string {
	return filepath.Join(s.files, filepath.FromSlash(name))
}

// waitForSessions waits until the server has finished every session it has
// started, so that everything they log has been logged. If the server is
// sftpit's, its sessions are ended first, as a reset ends them, which also
// ends an outage.
func (s *testServer) waitForSessions() { s.wait() }

// counts returns what the server's rule id has done.
func (s *testServer) counts(id string) faults.Counts {
	return s.sftpit.Rules().Counts[id]
}

// releaseStalls releases the server's stalls and freezes in progress.
func (s *testServer) releaseStalls() {
	s.sftpit.ReleaseStalls()
}

// startServer starts a server that routes each session as via says, wired
// by hand for a test that needs what the configuration cannot give: the
// direct route, or faults chosen by a Go function. A proxied session goes
// through the same handler as sftpit serve and runs with opts, logging
// nothing unless opts has a Logger.
func startServer(tb testing.TB, via route, opts sftpproxy.Options) *testServer {
	tb.Helper()
	return startLimitedServer(tb, via, opts, config.DefaultLimits())
}

// startLimitedServer is startServer with limits on the server's files.
func startLimitedServer(tb testing.TB, via route, opts sftpproxy.Options, limits backend.Limits) *testServer {
	tb.Helper()
	workspace, err := server.NewWorkspace()
	if err != nil {
		tb.Fatalf("NewWorkspace: %v", err)
	}
	tb.Cleanup(func() {
		if err := workspace.Close(); err != nil {
			tb.Errorf("close the workspace: %v", err)
		}
	})
	root, err := os.OpenRoot(workspace.FilesDir())
	if err != nil {
		tb.Fatalf("OpenRoot: %v", err)
	}
	tb.Cleanup(func() { root.Close() })
	logger := slog.New(slog.DiscardHandler)
	embedded, err := backend.New(root, backend.Options{Limits: limits, Logger: logger})
	if err != nil {
		tb.Fatalf("backend.New: %v", err)
	}

	handler := func(_ context.Context, conn *sshfront.Conn, channel io.ReadWriteCloser) error {
		return embedded.Serve(channel, conn.Home(), conn.Root(), nil)
	}
	if via == proxied {
		if opts.Logger == nil {
			opts.Logger = logger
		}
		handler = server.Handler(server.EmbeddedOpener(embedded, nil), nil, config.Policy{}, opts)
	}
	var sessions sync.WaitGroup
	s := &testServer{files: workspace.FilesDir(), wait: sessions.Wait}
	serveSession := handler
	handler = func(ctx context.Context, conn *sshfront.Conn, channel io.ReadWriteCloser) error {
		sessions.Add(1)
		defer sessions.Done()
		return serveSession(ctx, conn, channel)
	}
	srv, err := sshfront.New(sshfront.Config{
		HostKeys: hostKeys,
		Users:    testUsers(),
		Handler:  handler,
		Logger:   logger,
	})
	if err != nil {
		tb.Fatalf("sshfront.New: %v", err)
	}
	s.addr = serve(tb, srv)
	_, s.port, err = net.SplitHostPort(s.addr)
	if err != nil {
		tb.Fatalf("SplitHostPort: %v", err)
	}
	return s
}

// startFaults starts a server, as sftpit serve does, adds faults to it, as
// the API does, and logs to logger, or nowhere if it is nil.
func startFaults(tb testing.TB, logger *slog.Logger, faults ...config.Fault) *testServer {
	tb.Helper()
	srv := startSftpit(tb, server.Options{Logger: logger})
	for _, f := range faults {
		if _, err := srv.sftpit.AddFault(f); err != nil {
			tb.Fatalf("AddFault(%+v): %v", f, err)
		}
	}
	return srv
}

// startSftpit starts a server with opts, as sftpit serve does. It is the test
// user's, with the default storage limits, and logs nowhere, unless opts says
// otherwise.
func startSftpit(tb testing.TB, opts server.Options) *testServer {
	tb.Helper()
	workspace, err := server.NewWorkspace()
	if err != nil {
		tb.Fatalf("NewWorkspace: %v", err)
	}
	tb.Cleanup(func() {
		if err := workspace.Close(); err != nil {
			tb.Errorf("close the workspace: %v", err)
		}
	})
	opts.SSH.HostKeys = hostKeys
	if opts.SSH.Users == nil {
		opts.SSH.Users = testUsers()
	}
	if opts.Limits == (backend.Limits{}) {
		opts.Limits = config.DefaultLimits()
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	srv, err := server.Start(workspace, opts)
	if err != nil {
		tb.Fatalf("server.Start: %v", err)
	}
	tb.Cleanup(func() {
		if err := srv.Close(); err != nil {
			tb.Errorf("close the server: %v", err)
		}
	})
	s := &testServer{addr: serve(tb, srv.SSH()), files: srv.FilesDir(), sftpit: srv}
	// Pause waits for every connection's sessions to end, and Resume admits
	// clients again.
	s.wait = func() {
		if err := srv.SSH().Pause(tb.Context()); err != nil {
			tb.Errorf("wait for the sessions: %v", err)
		}
		srv.SSH().Resume()
	}
	if _, s.port, err = net.SplitHostPort(s.addr); err != nil {
		tb.Fatalf("SplitHostPort: %v", err)
	}
	return s
}

// testUsers are the users of a server: the test user, with a password and
// the client key.
func testUsers() []sshfront.User {
	return []sshfront.User{{Name: testUser, Password: testPassword, AuthorizedKeys: []ssh.PublicKey{clientSigner.PublicKey()}, Home: "/"}}
}

// serve serves srv on a loopback port until the test ends, and returns the
// address.
func serve(tb testing.TB, srv *sshfront.Server) string {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("Listen: %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	tb.Cleanup(func() {
		if err := srv.Close(); err != nil {
			tb.Errorf("close the server: %v", err)
		}
		if err := <-served; !errors.Is(err, sshfront.ErrServerClosed) {
			tb.Errorf("Serve: %v", err)
		}
	})
	return ln.Addr().String()
}

// treeEntry describes one file or directory under a backend directory.
type treeEntry struct {
	path   string
	mode   fs.FileMode
	size   int64
	sha256 string
	mtime  string
}

func (e treeEntry) String() string {
	return fmt.Sprintf("%s %v size=%d sha256=%s mtime=%s", e.path, e.mode, e.size, e.sha256, e.mtime)
}

// readTree describes everything under dir. A modification time before since
// was set by the client and is recorded exactly; a later one is recorded as
// "recent", because it differs between runs.
func readTree(t *testing.T, dir string, since time.Time) []treeEntry {
	t.Helper()
	var entries []treeEntry
	err := filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil || name == dir {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, name)
		if err != nil {
			return err
		}
		e := treeEntry{path: filepath.ToSlash(rel), mode: info.Mode(), mtime: "recent"}
		if info.ModTime().Before(since) {
			e.mtime = info.ModTime().UTC().Format(time.RFC3339)
		}
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			e.size = int64(len(data))
			e.sha256 = digest(data)
		}
		entries = append(entries, e)
		return nil
	})
	if err != nil {
		t.Fatalf("read tree %s: %v", dir, err)
	}
	return entries
}

func digest(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// assertSameLines fails with both versions when direct and proxied differ.
func assertSameLines[T fmt.Stringer](t *testing.T, what string, direct, proxied []T) {
	t.Helper()
	d, p := lines(direct), lines(proxied)
	if d == p {
		return
	}
	t.Errorf("%s differs through the proxy\n--- direct\n%s\n--- proxied\n%s", what, d, p)
}

func lines[T fmt.Stringer](items []T) string {
	var b strings.Builder
	for _, item := range items {
		b.WriteString(item.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// assertFiles checks the content of the regular files in tree against want,
// which maps each path to its content, and that no other files exist.
func assertFiles(t *testing.T, tree []treeEntry, want map[string][]byte) {
	t.Helper()
	got := make(map[string]string)
	for _, e := range tree {
		if e.mode.IsRegular() {
			got[e.path] = e.sha256
		}
	}
	for name, content := range want {
		if got[name] != digest(content) {
			t.Errorf("%s: sha256 %q, want %d bytes with sha256 %s", name, got[name], len(content), digest(content))
		}
		delete(got, name)
	}
	for name := range got {
		t.Errorf("unexpected file %s", name)
	}
}

func writeFile(tb testing.TB, name string, data []byte) {
	tb.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		tb.Fatalf("write %s: %v", name, err)
	}
}

func writeClientKey(tb testing.TB, dir string) string {
	tb.Helper()
	block, err := ssh.MarshalPrivateKey(clientKey, "")
	if err != nil {
		tb.Fatalf("marshal client key: %v", err)
	}
	name := filepath.Join(dir, "id_ed25519")
	writeFile(tb, name, pem.EncodeToMemory(block))
	return name
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// line is one line of a client's transcript.
type line string

func (l line) String() string { return string(l) }

func splitLines(out []byte) []line {
	var ls []line
	for s := range strings.SplitSeq(strings.TrimRight(string(out), "\n"), "\n") {
		ls = append(ls, line(s))
	}
	return ls
}

// capturedLog collects what a server and its rules log, for a test to check.
type capturedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *capturedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *capturedLog) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(l, nil))
}

func (l *capturedLog) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// connID matches the connection a session's log record names.
var connID = regexp.MustCompile(`conn=\d+ `)

// assertHolds checks that the file at the virtual path name holds want, or
// that there is no file there if want is nil.
func assertHolds(t *testing.T, srv *testServer, name string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(srv.path(name))
	switch {
	case want == nil && !errors.Is(err, fs.ErrNotExist):
		t.Errorf("%s holds %d bytes (%v), want no file", name, len(got), err)
	case want != nil && (err != nil || !bytes.Equal(got, want)):
		t.Errorf("%s holds %d bytes with SHA-256 %s (%v), want %d with %s", name, len(got), digest(got), err, len(want), digest(want))
	}
}

// pkgSFTPClient logs in to srv over SSH with pkg/sftp's client, using auth.
// Closing the client closes the connection too.
func pkgSFTPClient(tb testing.TB, srv *testServer, auth ssh.AuthMethod) *sshSFTPClient {
	tb.Helper()
	conn, err := ssh.Dial("tcp", srv.addr, &ssh.ClientConfig{
		User: testUser,
		Auth: []ssh.AuthMethod{auth},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			for _, k := range hostKeys {
				if bytes.Equal(k.PublicKey().Marshal(), key.Marshal()) {
					return nil
				}
			}
			return fmt.Errorf("unknown host key %s", key.Type())
		},
	})
	if err != nil {
		tb.Fatalf("ssh.Dial: %v", err)
	}
	c, err := sftp.NewClient(conn, sftp.UseConcurrentWrites(true))
	if err != nil {
		conn.Close()
		tb.Fatalf("sftp.NewClient: %v", err)
	}
	return &sshSFTPClient{Client: c, conn: conn}
}

type sshSFTPClient struct {
	*sftp.Client
	conn *ssh.Client
}

func (c *sshSFTPClient) Close() error {
	return errors.Join(c.Client.Close(), c.conn.Close())
}

func transferWithOpenSSH(tb testing.TB, srv *testServer, work string, upload bool) {
	tb.Helper()
	sftpPath := openSSHOrSkip(tb)
	batch := "get /orders.csv orders.csv\n"
	if upload {
		batch = "put orders.csv /orders.csv\n"
	}
	if out, err := openSSH(tb, sftpPath, srv, work, batch); err != nil {
		tb.Fatalf("sftp failed: %v\n%s", err, out)
	}
}

// openSSHOrSkip returns the path of OpenSSH's sftp client, or skips the test
// if it cannot run.
func openSSHOrSkip(tb testing.TB) string {
	tb.Helper()
	if testing.Short() {
		tb.Skip("runs the OpenSSH sftp client")
	}
	sftpPath, err := exec.LookPath("sftp")
	if err != nil {
		tb.Skip("OpenSSH sftp client not installed")
	}
	return sftpPath
}

// skipUnlessCaseSensitive skips the test unless the volume that holds the
// test's temporary directories tells names that differ only in case apart,
// as Linux volumes do and macOS volumes usually do not.
func skipUnlessCaseSensitive(tb testing.TB) {
	tb.Helper()
	dir := tb.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Probe"), nil, 0o600); err != nil {
		tb.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "probe")); err == nil {
		tb.Skip("the host volume ignores case, so names that differ only in case are one file")
	}
}

// openSSH runs batch with the OpenSSH sftp client in work, adding options to
// its command line, and returns everything it printed.
func openSSH(tb testing.TB, sftpPath string, srv *testServer, work, batch string, options ...string) ([]byte, error) {
	tb.Helper()
	return openSSHCommand(tb, sftpPath, srv, work, batch, options...).CombinedOutput()
}

// openSSHCommand returns the command with which openSSH runs batch. Its
// setup can fail the test, so it runs on the test's goroutine, and the
// command can then run on another.
func openSSHCommand(tb testing.TB, sftpPath string, srv *testServer, work, batch string, options ...string) *exec.Cmd {
	tb.Helper()
	dir := tb.TempDir()
	keyFile := writeClientKey(tb, dir)
	var known []string
	for _, key := range hostKeys {
		known = append(known, knownhosts.Line([]string{srv.addr}, key.PublicKey()))
	}
	knownHosts := filepath.Join(dir, "known_hosts")
	writeFile(tb, knownHosts, []byte(strings.Join(known, "\n")+"\n"))
	batchFile := filepath.Join(dir, "batch")
	writeFile(tb, batchFile, []byte(batch))

	ctx, cancel := context.WithTimeout(tb.Context(), clientTimeout)
	tb.Cleanup(cancel)
	args := []string{
		"-b", batchFile,
		"-P", srv.port,
		"-F", os.DevNull,
		"-i", keyFile,
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "GlobalKnownHostsFile=" + os.DevNull,
	}
	for _, o := range options {
		args = append(args, "-o", o)
	}
	cmd := exec.CommandContext(ctx, sftpPath, append(args, testUser+"@127.0.0.1")...)
	cmd.Dir = work
	return cmd
}

// outcome is how a client saw an operation end, which shows what sftpit
// sent it: a reply, an error status or the end of the connection. How the
// client words an error is left out, as that is the client's own.
type outcome string

const (
	completed outcome = "completed"
	// lost is an operation that failed without an SFTP status, as one
	// does when its connection ends.
	lost outcome = "connection lost"
)

// refused is the outcome of an operation that the server answered with
// status.
func refused(status sftpwire.StatusCode) outcome {
	return outcome("refused with " + status.String())
}

// openSSHOutcome returns the outcome of the command in a batch that the
// test faults, which must start with "-" so that only a lost connection
// ends sftp with an error. sftp prints a refusal's status with the message
// OpenSSH's server sends with it.
func openSSHOutcome(out []byte, err error) outcome {
	if err != nil {
		return lost
	}
	for _, status := range []sftpwire.StatusCode{sftpwire.StatusNoSuchFile, sftpwire.StatusPermissionDenied, sftpwire.StatusFailure, sftpwire.StatusOpUnsupported} {
		if strings.Contains(string(out), ": "+status.Message()) {
			return refused(status)
		}
	}
	return completed
}

// uploadCutoff is where partial uploads are cut off. It falls inside a
// write, so the write that crosses it is trimmed.
const uploadCutoff = 1<<20 + 1000

// The paths an application uploads to and then publishes at.
const (
	temporaryPath = "/incoming/orders.csv.part"
	publishedPath = "/incoming/orders.csv"
)

// faultsOf adapts choose, which chooses an action for each request, to
// sftpproxy.Options.Faults, as faults that no rule chose.
func faultsOf(choose func(sftpproxy.Request) sftpproxy.Action) func(sftpproxy.Request) sftpproxy.Fault {
	return func(r sftpproxy.Request) sftpproxy.Fault { return sftpproxy.Fault{Action: choose(r)} }
}
