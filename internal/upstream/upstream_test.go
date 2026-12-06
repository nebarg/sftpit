package upstream_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/nebarg/sftpit/internal/sftpwire"
	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/testutil"
	"github.com/nebarg/sftpit/internal/upstream"
)

func TestConnectTrustsTheHostKeyItIsGiven(t *testing.T) {
	ln := listen(t)
	startServer(t, ln, hostKeys, nil, sshfront.Hooks{})
	addr := ln.Addr().String()

	for _, key := range hostKeys {
		t.Run(key.PublicKey().Type(), func(t *testing.T) {
			u := connect(t, upstream.Config{
				Address:  addr,
				User:     testUser,
				Password: testPassword,
				HostKey:  ssh.FingerprintSHA256(key.PublicKey()),
			})
			if got := ssh.FingerprintSHA256(u.HostKey()); got != ssh.FingerprintSHA256(key.PublicKey()) {
				t.Errorf("HostKey is %s, want %s", got, ssh.FingerprintSHA256(key.PublicKey()))
			}
			roundTrip(t, u, "/"+key.PublicKey().Type())
		})
	}
}

func TestConnectTrustsAHostKeyInKnownHosts(t *testing.T) {
	ln := listen(t)
	startServer(t, ln, hostKeys, nil, sshfront.Hooks{})
	addr := ln.Addr().String()
	ecdsaKey := hostKeys[1].PublicKey()
	knownHosts := testutil.WriteFile(t, filepath.Join(t.TempDir(), "known_hosts"),
		knownhosts.Line([]string{"other.example.com"}, hostKeys[0].PublicKey())+"\n"+
			knownhosts.Line([]string{addr}, ecdsaKey)+"\n")

	u := connect(t, upstream.Config{Address: addr, User: testUser, Password: testPassword, KnownHosts: knownHosts})
	if got := ssh.FingerprintSHA256(u.HostKey()); got != ssh.FingerprintSHA256(ecdsaKey) {
		t.Errorf("HostKey is %s, want the ECDSA key %s", got, ssh.FingerprintSHA256(ecdsaKey))
	}
	roundTrip(t, u, "/file")
}

func TestConnectListsTheServersHostKeysWhenItTrustsNone(t *testing.T) {
	ln := listen(t)
	startServer(t, ln, hostKeys, nil, sshfront.Hooks{})
	addr := ln.Addr().String()
	otherKey := newKey(t).PublicKey()
	dir := t.TempDir()

	for _, tc := range []struct {
		name       string
		hostKey    string
		knownHosts string
		reason     string
	}{
		{
			name:   "no host key",
			reason: "no host key to check " + addr + " against",
		},
		{
			name:    "another host key",
			hostKey: ssh.FingerprintSHA256(otherKey),
			reason:  addr + " has no host key " + ssh.FingerprintSHA256(otherKey),
		},
		{
			name:       "another host in known_hosts",
			knownHosts: testutil.WriteFile(t, filepath.Join(dir, "other_host"), knownhosts.Line([]string{"other.example.com"}, hostKeys[0].PublicKey())+"\n"),
			reason:     "lists none of the host keys of " + addr,
		},
		{
			name:       "another key in known_hosts",
			knownHosts: testutil.WriteFile(t, filepath.Join(dir, "other_key"), knownhosts.Line([]string{addr}, otherKey)+"\n"),
			reason:     "lists none of the host keys of " + addr,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := upstream.Connect(t.Context(), upstream.Config{
				Address:    addr,
				User:       testUser,
				Password:   testPassword,
				HostKey:    tc.hostKey,
				KnownHosts: tc.knownHosts,
			})
			var hostKeyErr *upstream.HostKeyError
			if !errors.As(err, &hostKeyErr) {
				t.Fatalf("Connect returned %v, want a HostKeyError", err)
			}
			want := fingerprints(publicKeys(hostKeys))
			if got := fingerprints(hostKeyErr.Offered); !slices.Equal(got, want) {
				t.Errorf("Offered %v, want %v", got, want)
			}
			if !strings.Contains(err.Error(), tc.reason) || !strings.Contains(err.Error(), "ssh-ed25519 "+want[0]) {
				t.Errorf("error %q does not say %q and name the host keys", err, tc.reason)
			}
		})
	}
}

func TestConnectRefusesSftpitsOwnHostKey(t *testing.T) {
	ln := listen(t)
	startServer(t, ln, hostKeys, nil, sshfront.Hooks{})

	_, err := upstream.Connect(t.Context(), upstream.Config{
		Address:     ln.Addr().String(),
		User:        testUser,
		Password:    testPassword,
		HostKey:     ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
		OwnHostKeys: publicKeys(hostKeys),
	})
	if err == nil || !strings.Contains(err.Error(), "sftpit itself") {
		t.Errorf("Connect returned %v, want it to refuse sftpit itself", err)
	}
}

func TestConnectLogsInWithAKey(t *testing.T) {
	ln := listen(t)
	clientKey := newKey(t)
	startServer(t, ln, hostKeys, clientKey, sshfront.Hooks{})

	u := connect(t, upstream.Config{
		Address: ln.Addr().String(),
		User:    testUser,
		Key:     clientKey,
		HostKey: ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
	})
	roundTrip(t, u, "/file")
}

func TestConnectAnswersKeyboardInteractiveWithThePassword(t *testing.T) {
	addr := startKeyboardInteractiveServer(t)

	u := connect(t, upstream.Config{
		Address:  addr,
		User:     testUser,
		Password: testPassword,
		HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
	})
	roundTrip(t, u, "/file")
}

func TestConnectOffersInsecureAlgorithmsOnlyWhenAsked(t *testing.T) {
	addr := startLegacyServer(t)
	cfg := upstream.Config{
		Address:  addr,
		User:     testUser,
		Password: testPassword,
		HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
	}

	var negotiation *ssh.AlgorithmNegotiationError
	if _, err := upstream.Connect(t.Context(), cfg); !errors.As(err, &negotiation) {
		t.Fatalf("Connect without legacy algorithms returned %v, want an *ssh.AlgorithmNegotiationError", err)
	}

	cfg.LegacyAlgorithms = true
	roundTrip(t, connect(t, cfg), "/file")
}

func TestConnectAcceptsASHA1HostKeySignatureOnlyWhenAsked(t *testing.T) {
	addr, key := startSHA1OnlyServer(t)
	cfg := upstream.Config{
		Address:  addr,
		User:     testUser,
		Password: testPassword,
		HostKey:  ssh.FingerprintSHA256(key.PublicKey()),
	}

	_, err := upstream.Connect(t.Context(), cfg)
	if err == nil || !strings.Contains(err.Error(), "offers no type of host key that sftpit supports") {
		t.Fatalf("Connect without legacy algorithms returned %v, want the host key refused as unsupported", err)
	}

	cfg.LegacyAlgorithms = true
	roundTrip(t, connect(t, cfg), "/file")
}

func TestConnectReportsARefusedLogin(t *testing.T) {
	ln := listen(t)
	startServer(t, ln, hostKeys, newKey(t), sshfront.Hooks{})
	addr := ln.Addr().String()

	for _, cfg := range []upstream.Config{
		{Password: "wrong"},
		{Key: newKey(t)},
	} {
		cfg.Address, cfg.User, cfg.HostKey = addr, testUser, ssh.FingerprintSHA256(hostKeys[0].PublicKey())
		_, err := upstream.Connect(t.Context(), cfg)
		if want := "log in to " + addr + " as " + testUser; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Connect returned %v, want an error that says %q", err, want)
		}
	}
}

func TestConnectReportsAServerThatIsNotThere(t *testing.T) {
	ln := listen(t)
	addr := ln.Addr().String()
	ln.Close()

	_, err := upstream.Connect(t.Context(), upstream.Config{
		Address:  addr,
		User:     testUser,
		Password: testPassword,
		HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
	})
	if err == nil || !strings.Contains(err.Error(), "connect to "+addr) {
		t.Errorf("Connect returned %v, want an error that says it could not connect", err)
	}
}

func TestConnectSaysWhenTheServerClosesTheConnectionAtOnce(t *testing.T) {
	// The listener closes each connection as it accepts it, as a server
	// does when too many connections are logging in to it at once.
	ln := listen(t)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	_, err := upstream.Connect(t.Context(), upstream.Config{
		Address:  ln.Addr().String(),
		User:     testUser,
		Password: testPassword,
		HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
	})
	if want := ln.Addr().String() + " closed the connection before sftpit could log in"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Connect returned %v, want an error that says %q", err, want)
	}
}

func TestConnectStopsWhenCancelled(t *testing.T) {
	// The listener accepts connections, but nothing answers them.
	ln := listen(t)
	t.Cleanup(func() { ln.Close() })
	go func() {
		var conns []net.Conn
		for {
			conn, err := ln.Accept()
			if err != nil {
				for _, c := range conns {
					c.Close()
				}
				return
			}
			conns = append(conns, conn)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := upstream.Connect(ctx, upstream.Config{
			Address:  ln.Addr().String(),
			User:     testUser,
			Password: testPassword,
			HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
		})
		done <- err
	}()
	if err := testutil.Receive(t, done); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Connect returned %v, want context.DeadlineExceeded", err)
	}
}

func TestConnectRefusesAServerThatDoesNotNegotiateSFTP(t *testing.T) {
	tests := []struct {
		name      string
		subsystem func(ssh.Channel)
		want      string
	}{
		{"one whose subsystem exits at once", func(channel ssh.Channel) { channel.Close() }, "EOF"},
		{"one that speaks another version", func(channel ssh.Channel) {
			if _, err := sftpwire.ReadPacket(channel, 1024); err == nil {
				_, _ = channel.Write(sftpwire.AppendVersion(nil, sftpwire.Version{Version: 6}))
			}
		}, "speaks SFTP version 6, not 3"},
		{"one that answers with something other than VERSION", func(channel ssh.Channel) {
			if _, err := sftpwire.ReadPacket(channel, 1024); err == nil {
				_, _ = channel.Write(sftpwire.AppendPacket(nil, 0, &sftpwire.StatusReply{Code: sftpwire.StatusFailure}))
			}
		}, "SSH_FXP_STATUS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := startSSHServer(t, passwordLogin(), tt.subsystem)
			_, err := upstream.Connect(t.Context(), upstream.Config{
				Address:  addr,
				User:     testUser,
				Password: testPassword,
				HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
			})
			if want := "upstream: start SFTP on " + addr; err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Connect returned %v, want an error that says %q and %q", err, want, tt.want)
			}
		})
	}
}

func TestConnectStopsWaitingForTheServersVersionWhenCancelled(t *testing.T) {
	initSent := make(chan struct{}, 1)
	addr := startSSHServer(t, passwordLogin(), func(channel ssh.Channel) {
		if _, err := sftpwire.ReadPacket(channel, 1024); err == nil {
			initSent <- struct{}{}
			_, _ = io.Copy(io.Discard, channel)
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := upstream.Connect(ctx, upstream.Config{
			Address:  addr,
			User:     testUser,
			Password: testPassword,
			HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
		})
		done <- err
	}()
	testutil.Receive(t, initSent)
	cancel()
	if err := testutil.Receive(t, done); !errors.Is(err, context.Canceled) {
		t.Errorf("Connect returned %v, want context.Canceled", err)
	}
}

func TestConnectRefusesAnIncompleteConfig(t *testing.T) {
	fingerprint := ssh.FingerprintSHA256(hostKeys[0].PublicKey())
	for _, tc := range []struct {
		name string
		cfg  upstream.Config
		want string
	}{
		{"no port", upstream.Config{Address: "staging.example.com", User: testUser, Password: testPassword, HostKey: fingerprint}, "missing port"},
		{"no user", upstream.Config{Address: "staging.example.com:22", Password: testPassword, HostKey: fingerprint}, "no user"},
		{"no credential", upstream.Config{Address: "staging.example.com:22", User: testUser, HostKey: fingerprint}, "no password or key"},
		{"two credentials", upstream.Config{Address: "staging.example.com:22", User: testUser, Password: testPassword, Key: newKey(t), HostKey: fingerprint}, "not both"},
		{"two host key checks", upstream.Config{Address: "staging.example.com:22", User: testUser, Password: testPassword, HostKey: fingerprint, KnownHosts: "known_hosts"}, "not both"},
		{"not a fingerprint", upstream.Config{Address: "staging.example.com:22", User: testUser, Password: testPassword, HostKey: "SHA256:abc"}, "not a SHA256 fingerprint"},
		{"MD5 fingerprint", upstream.Config{Address: "staging.example.com:22", User: testUser, Password: testPassword, HostKey: ssh.FingerprintLegacyMD5(hostKeys[0].PublicKey())}, "not a SHA256 fingerprint"},
		{"no known_hosts", upstream.Config{Address: "staging.example.com:22", User: testUser, Password: testPassword, KnownHosts: filepath.Join(t.TempDir(), "missing")}, "known_hosts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := upstream.Connect(t.Context(), tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Connect returned %v, want an error that says %q", err, tc.want)
			}
		})
	}
}

func TestOpenRefusesAHostKeyThatHasChanged(t *testing.T) {
	ln := listen(t)
	srv := startServer(t, ln, hostKeys, nil, sshfront.Hooks{})
	addr := ln.Addr().String()
	u := connect(t, upstream.Config{
		Address:  addr,
		User:     testUser,
		Password: testPassword,
		HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
	})

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen on %s again: %v", addr, err)
	}
	replacement := newKey(t)
	startServer(t, ln, []ssh.Signer{replacement}, nil, sshfront.Hooks{})

	_, err = u.Open(t.Context())
	var hostKeyErr *upstream.HostKeyError
	if !errors.As(err, &hostKeyErr) {
		t.Fatalf("Open returned %v, want a HostKeyError", err)
	}
	if got, want := fingerprints(hostKeyErr.Offered), fingerprints([]ssh.PublicKey{replacement.PublicKey()}); !slices.Equal(got, want) {
		t.Errorf("Offered %v, want %v", got, want)
	}
}

func TestClosingAnOpenedChannelEndsItsConnection(t *testing.T) {
	ln := listen(t)
	disconnected := make(chan struct{}, 4)
	startServer(t, ln, hostKeys, nil, sshfront.Hooks{
		Disconnect: func(*sshfront.Conn) { disconnected <- struct{}{} },
	})
	u := connect(t, upstream.Config{
		Address:  ln.Addr().String(),
		User:     testUser,
		Password: testPassword,
		HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
	})
	testutil.Receive(t, disconnected) // Connect's own check

	channel, err := u.Open(t.Context())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := channel.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	testutil.Receive(t, disconnected)
	// The server may close the connection first, which is no error.
	if err := channel.Close(); err != nil {
		t.Errorf("Close of a closed connection: %v", err)
	}
}

func TestAnOpenedChannelServesSFTPWhileTheServerWritesToStderr(t *testing.T) {
	// More than the channel's window, which unread stderr would use up.
	addr := startNoisyServer(t, 8<<20)
	u := connect(t, upstream.Config{
		Address:  addr,
		User:     testUser,
		Password: testPassword,
		HostKey:  ssh.FingerprintSHA256(hostKeys[0].PublicKey()),
	})
	channel, err := u.Open(t.Context())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer channel.Close()

	served := make(chan error, 1)
	go func() {
		client, err := sftp.NewClientPipe(channel, channel)
		if err == nil {
			_, err = client.Getwd()
			client.Close()
		}
		served <- err
	}()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("SFTP failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("SFTP got no reply while the server wrote to stderr")
	}
}

func TestReadKeyRefusesAKeyThatNeedsAPassphrase(t *testing.T) {
	dir := t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	plainPath := testutil.WriteFile(t, filepath.Join(dir, "plain"), string(pem.EncodeToMemory(plain)))
	lockedPath := testutil.WriteFile(t, filepath.Join(dir, "locked"), string(pem.EncodeToMemory(locked)))

	if _, err := upstream.ReadKey(plainPath); err != nil {
		t.Errorf("ReadKey(%s): %v", plainPath, err)
	}
	if _, err := upstream.ReadKey(lockedPath); err == nil || !strings.Contains(err.Error(), "needs a passphrase") {
		t.Errorf("ReadKey(%s) returned %v, want an error that says it needs a passphrase", lockedPath, err)
	}
	if _, err := upstream.ReadKey(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ReadKey of a missing file returned %v, want os.ErrNotExist", err)
	}
}

func connect(t *testing.T, cfg upstream.Config) *upstream.Upstream {
	t.Helper()
	u, err := upstream.Connect(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	return u
}

// roundTrip opens an SFTP session on u, writes a file at path and reads it
// back.
func roundTrip(t *testing.T, u *upstream.Upstream, path string) {
	t.Helper()
	channel, err := u.Open(t.Context())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	client, err := sftp.NewClientPipe(channel, channel)
	if err != nil {
		t.Fatalf("NewClientPipe: %v", err)
	}
	defer client.Close()

	f, err := client.Create(path)
	if err != nil {
		t.Fatalf("Create(%s): %v", path, err)
	}
	if _, err := f.Write([]byte("staging")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	f, err = client.Open(path)
	if err != nil {
		t.Fatalf("Open(%s): %v", path, err)
	}
	defer f.Close()
	got, err := io.ReadAll(f)
	if err != nil || string(got) != "staging" {
		t.Errorf("read back %q, %v; want %q", got, err, "staging")
	}
}
