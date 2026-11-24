package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/testutil"
)

const startTimeout = 10 * time.Second

// TestMain gives the tests a user config directory of their own, so that
// serve never touches the user's own host keys, and a container profile
// finds none mounted.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sftpit-cmd-config-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	userConfigDir = func() (string, error) { return dir, nil }
	containerHostKeyDir = filepath.Join(dir, "no-mounted-host-keys")
	containerHomeDir = filepath.Join(dir, "no-mounted-homes")
	containerMountTable = filepath.Join(dir, "no-mount-table")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// running is a serve command running in the background.
type running struct {
	stdout, stderr *testutil.SyncBuffer
	addr, apiAddr  string
	workspace      string
	run            string
	cancel         context.CancelFunc
	code           chan int
}

var (
	addrLine      = regexp.MustCompile(`serving SFTP on (\S+)`)
	apiLine       = regexp.MustCompile(`API: http://(\S+)/api/`)
	workspaceLine = regexp.MustCompile(`workspace: (.+) \((?:deleted|kept)`)
	runLine       = regexp.MustCompile(`run: (\S+)`)
)

// commandContext returns a context for a command that is meant to return on
// its own, which ends it if a regression keeps it running.
func commandContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), startTimeout)
	t.Cleanup(cancel)
	return ctx
}

// startServe runs serve with args, after flags for free ports for SFTP and
// the control API, which args can override.
func startServe(t *testing.T, args ...string) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	s := &running{stdout: &testutil.SyncBuffer{}, stderr: &testutil.SyncBuffer{}, cancel: cancel, code: make(chan int, 1)}
	args = append([]string{"serve", "--sftp-listen", "127.0.0.1:0", "--http-listen", "127.0.0.1:0"}, args...)
	go func() { s.code <- run(ctx, args, s.stdout, s.stderr) }()
	t.Cleanup(func() { s.stop(t) })

	deadline := time.Now().Add(startTimeout)
	for !strings.Contains(s.stdout.String(), "Press Ctrl+C to stop.") {
		select {
		case code := <-s.code:
			// stop, in the cleanup, needs the code too.
			s.code <- code
			t.Fatalf("serve exited with %d before starting\nstderr:\n%s", code, s.stderr.String())
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve did not start\nstdout:\n%s\nstderr:\n%s", s.stdout.String(), s.stderr.String())
		}
	}
	out := s.stdout.String()
	s.addr = addrLine.FindStringSubmatch(out)[1]
	s.apiAddr = apiLine.FindStringSubmatch(out)[1]
	s.workspace = workspaceLine.FindStringSubmatch(out)[1]
	s.run = runLine.FindStringSubmatch(out)[1]
	return s
}

// files returns the directory of the run's files.
func (s *running) files() string {
	return filepath.Join(s.workspace, "runs", s.run, "fs")
}

// stop cancels the command and returns its exit code. It can be called
// more than once.
func (s *running) stop(t *testing.T) int {
	t.Helper()
	s.cancel()
	select {
	case code := <-s.code:
		s.code <- code
		return code
	case <-time.After(startTimeout):
		t.Fatal("serve did not stop")
		return 0
	}
}

// login opens an SSH connection as user with auth, checking the host key
// against the banner.
func (s *running) login(user string, auth ssh.AuthMethod) (*ssh.Client, error) {
	want := fingerprints(s.stdout.String())
	return ssh.Dial("tcp", s.addr, &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{auth},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if !strings.Contains(want, ssh.FingerprintSHA256(key)) {
				return fmt.Errorf("host key %s is not in the banner", ssh.FingerprintSHA256(key))
			}
			return nil
		},
		Timeout: startTimeout,
	})
}

func (s *running) dial(t *testing.T, user, password string) *sftp.Client {
	t.Helper()
	return s.sftpClient(t, user, ssh.Password(password))
}

// sftpClient logs in as user with auth and starts an SFTP session.
func (s *running) sftpClient(t *testing.T, user string, auth ssh.AuthMethod) *sftp.Client {
	t.Helper()
	conn, err := s.login(user, auth)
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	c, err := sftp.NewClient(conn)
	if err != nil {
		conn.Close()
		t.Fatalf("sftp.NewClient: %v", err)
	}
	t.Cleanup(func() {
		c.Close()
		conn.Close()
	})
	return c
}

var fingerprintPattern = regexp.MustCompile(`SHA256:\S+`)

// fingerprints returns the host-key fingerprints in a banner, space
// separated.
func fingerprints(banner string) string {
	return strings.Join(fingerprintPattern.FindAllString(banner, -1), " ")
}

// writeEd25519HostKey writes a new Ed25519 host key as name in dir, as a
// mount would put it there.
func writeEd25519HostKey(t *testing.T, dir, name string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(dir, name), string(pem.EncodeToMemory(block)))
}

// writeUserKey generates a key pair and writes its public key as name in
// the keys directory of the user in homes, as a mount would put it there.
// It returns the auth method that logs in with the private key.
func writeUserKey(t *testing.T, homes, user, name string) ssh.AuthMethod {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(homes, user, ".ssh", "keys", name), string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return ssh.PublicKeys(signer)
}

// withMountedHomeDir makes dir the container profile's home directory for
// the test.
func withMountedHomeDir(t *testing.T, dir string) {
	t.Helper()
	previous := containerHomeDir
	containerHomeDir = dir
	t.Cleanup(func() { containerHomeDir = previous })
}

// withMountTable makes the container profile's mount table one that lists a
// mount at mountPoint, for the test.
func withMountTable(t *testing.T, mountPoint string) {
	t.Helper()
	table := testutil.WriteFile(t, filepath.Join(t.TempDir(), "mountinfo"), "1 0 0:1 / / rw - overlay overlay rw\n2 1 0:2 /src "+mountPoint+" rw - ext4 /dev/vda1 rw\n")
	previous := containerMountTable
	containerMountTable = table
	t.Cleanup(func() { containerMountTable = previous })
}

// withMountedHostKeyDir makes dir the container profile's host key
// directory for the test.
func withMountedHostKeyDir(t *testing.T, dir string) {
	t.Helper()
	previous := containerHostKeyDir
	containerHostKeyDir = dir
	t.Cleanup(func() { containerHostKeyDir = previous })
}

// goneReadyFile returns a ready file that a serve listening at httpAddr
// could have written before it stopped.
func goneReadyFile(httpAddr string) string {
	return `{"sftp_address": "127.0.0.1:1", "http_address": "` + httpAddr + `", "workspace": "/gone", "host_keys": [{"type": "ssh-ed25519", "fingerprint": "SHA256:x"}]}`
}

// serveHeldRequests serves HTTP on a loopback port with a handler that
// sends to started as each request arrives and answers done once finish is
// closed. It returns the server, its address, and a channel that receives
// what Serve returns.
func serveHeldRequests(t *testing.T, finish <-chan struct{}) (api *http.Server, addr string, started <-chan struct{}, served <-chan error) {
	t.Helper()
	arrived := make(chan struct{}, 1)
	api = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		<-finish
		fmt.Fprint(w, "done")
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	result := make(chan error, 1)
	go func() { result <- api.Serve(ln) }()
	return api, ln.Addr().String(), arrived, result
}

// getBody gets / from the HTTP server at addr and sends the body, or the
// error, to the channel it returns.
func getBody(addr string) <-chan string {
	body := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/")
		if err != nil {
			body <- err.Error()
			return
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			body <- err.Error()
			return
		}
		body <- string(data)
	}()
	return body
}

// awaitRefused waits until nothing listens at addr.
func awaitRefused(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(testutil.WaitTimeout)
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
