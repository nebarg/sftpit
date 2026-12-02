package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/control"
	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/testutil"
)

const (
	stagingUser     = "deploy"
	stagingPassword = "staging-password"
)

// staging is an SFTP server for sftpit to pass sessions through to, with
// an in-memory file system.
type staging struct {
	addr    string
	hostKey ssh.PublicKey
}

// startStaging starts a staging server that stagingUser logs in to with
// stagingPassword, or with the key in the file it returns.
func startStaging(t *testing.T) (*staging, string) {
	t.Helper()
	hostKey, _ := newSigner(t)
	clientKey, keyPEM := newSigner(t)
	keyFile := testutil.WriteFile(t, filepath.Join(t.TempDir(), "deploy_key"), keyPEM)
	files := sftp.InMemHandler()
	srv, err := sshfront.New(sshfront.Config{
		HostKeys: []ssh.Signer{hostKey},
		Users:    []sshfront.User{{Name: stagingUser, Password: stagingPassword, AuthorizedKeys: []ssh.PublicKey{clientKey.PublicKey()}}},
		Handler: func(_ context.Context, _ *sshfront.Conn, channel io.ReadWriteCloser) error {
			err := sftp.NewRequestServer(channel, files).Serve()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		},
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("sshfront.New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Close()
		if err := <-served; !errors.Is(err, sshfront.ErrServerClosed) {
			t.Errorf("staging's Serve: %v", err)
		}
	})
	return &staging{addr: ln.Addr().String(), hostKey: hostKey.PublicKey()}, keyFile
}

// read returns the content of the file name on the staging server.
func (s *staging) read(t *testing.T, name string) string {
	t.Helper()
	conn, err := ssh.Dial("tcp", s.addr, &ssh.ClientConfig{
		User:            stagingUser,
		Auth:            []ssh.AuthMethod{ssh.Password(stagingPassword)},
		HostKeyCallback: ssh.FixedHostKey(s.hostKey),
		Timeout:         startTimeout,
	})
	if err != nil {
		t.Fatalf("log in to staging: %v", err)
	}
	defer conn.Close()
	c, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatalf("sftp.NewClient: %v", err)
	}
	defer c.Close()
	f, err := c.Open(name)
	if err != nil {
		t.Fatalf("open %s on staging: %v", name, err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read %s on staging: %v", name, err)
	}
	return string(b)
}

// newSigner returns a new Ed25519 key and the private key in PEM.
func newSigner(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, string(pem.EncodeToMemory(block))
}

// passwordEnvFile writes an env file that holds password as the upstream's
// password, and returns its path.
func passwordEnvFile(t *testing.T, password string) string {
	t.Helper()
	return testutil.WriteFile(t, filepath.Join(t.TempDir(), "staging.env"), "SFTPIT_UPSTREAM_PASSWORD="+password+"\n")
}

func TestServePassesSessionsThroughToAnUpstream(t *testing.T) {
	st, _ := startStaging(t)
	ready := filepath.Join(t.TempDir(), "ready.json")
	fingerprint := ssh.FingerprintSHA256(st.hostKey)
	s := startServe(t, "--upstream", st.addr, "--upstream-user", stagingUser, "--upstream-host-key", fingerprint,
		"--env-file", passwordEnvFile(t, stagingPassword), "--ready-file", ready)

	banner := s.stdout.String()
	if want := "passing through to " + st.addr + " as " + stagingUser + " (host key ssh-ed25519 " + fingerprint + ")"; !strings.Contains(banner, want) {
		t.Errorf("the banner does not say %q:\n%s", want, banner)
	}
	if strings.Contains(banner, "files:") {
		t.Errorf("the banner names files of sftpit's own:\n%s", banner)
	}
	var rf readyFile
	if b, err := os.ReadFile(ready); err != nil || json.Unmarshal(b, &rf) != nil || rf.Upstream != st.addr || rf.Files != "" {
		t.Errorf("the ready file holds %+v (%v), want the upstream's address and no files", rf, err)
	}

	resp, err := http.Get("http://" + s.apiAddr + "/api/server")
	if err != nil {
		t.Fatalf("GET /api/server: %v", err)
	}
	var server control.Server
	err = json.NewDecoder(resp.Body).Decode(&server)
	resp.Body.Close()
	want := control.Upstream{Address: st.addr, User: stagingUser, HostKey: control.HostKey{Type: "ssh-ed25519", Fingerprint: fingerprint}}
	if err != nil || server.Upstream == nil || *server.Upstream != want || server.Files != "" {
		t.Errorf("/api/server gives upstream %+v and files %q (%v), want %+v and none", server.Upstream, server.Files, err, want)
	}

	c := s.dial(t, "test", "test")
	f, err := c.Create("/orders.csv")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := f.Write([]byte("a,b\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := st.read(t, "/orders.csv"); got != "a,b\n" {
		t.Errorf("staging holds %q, want what the client uploaded through sftpit", got)
	}

	if code := s.stop(t); code != exitOK {
		t.Errorf("exit code = %d, want %d\nstderr:\n%s", code, exitOK, s.stderr.String())
	}
}

func TestServeSaysWhichHostKeysAnUpstreamOffers(t *testing.T) {
	st, keyFile := startStaging(t)
	var stdout, stderr testutil.SyncBuffer
	code := run(commandContext(t), []string{"serve", "--sftp-listen", "127.0.0.1:0", "--http-listen", "127.0.0.1:0",
		"--upstream", st.addr, "--upstream-user", stagingUser, "--upstream-key", keyFile}, &stdout, &stderr)
	if code != exitUsage {
		t.Errorf("exit code = %d, want %d", code, exitUsage)
	}
	if want := "--upstream-host-key " + ssh.FingerprintSHA256(st.hostKey); !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr does not suggest %q:\n%s", want, stderr.String())
	}
}

func TestServeRefusesAnUpstreamWithAnotherHostKey(t *testing.T) {
	st, keyFile := startStaging(t)
	other, _ := newSigner(t)
	var stdout, stderr testutil.SyncBuffer
	code := run(commandContext(t), []string{"serve", "--sftp-listen", "127.0.0.1:0", "--http-listen", "127.0.0.1:0",
		"--upstream", st.addr, "--upstream-user", stagingUser, "--upstream-key", keyFile, "--upstream-host-key", ssh.FingerprintSHA256(other.PublicKey())}, &stdout, &stderr)
	if code != exitUsage {
		t.Errorf("exit code = %d, want %d", code, exitUsage)
	}
	if want := "has no host key " + ssh.FingerprintSHA256(other.PublicKey()); !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr does not say %q:\n%s", want, stderr.String())
	}
	if strings.Contains(stderr.String(), "To trust") {
		t.Errorf("stderr suggests trusting a host key that differs from the one given:\n%s", stderr.String())
	}
}

func TestServeReportsAnUpstreamThatRefusesTheLogin(t *testing.T) {
	st, _ := startStaging(t)
	_, otherKey := newSigner(t)
	otherKeyFile := testutil.WriteFile(t, filepath.Join(t.TempDir(), "other_key"), otherKey)
	for name, login := range map[string][]string{
		"password": {"--env-file", passwordEnvFile(t, "wrong")},
		"key":      {"--upstream-key", otherKeyFile},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr testutil.SyncBuffer
			args := append([]string{"serve", "--sftp-listen", "127.0.0.1:0", "--http-listen", "127.0.0.1:0",
				"--upstream", st.addr, "--upstream-user", stagingUser, "--upstream-host-key", ssh.FingerprintSHA256(st.hostKey)}, login...)
			if code := run(commandContext(t), args, &stdout, &stderr); code != exitFailure {
				t.Errorf("exit code = %d, want %d", code, exitFailure)
			}
			if want := "log in to " + st.addr + " as " + stagingUser; !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr does not say %q:\n%s", want, stderr.String())
			}
		})
	}
}
