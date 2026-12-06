package upstream_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/sshfront"
)

const (
	testUser     = "deploy"
	testPassword = "staging-password"
)

// hostKeys are an Ed25519, an ECDSA and an RSA key, in that order.
var hostKeys []ssh.Signer

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "upstream-hostkeys-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := 1
	if hostKeys, err = sshfront.LoadOrCreateHostKeys(dir, false); err != nil {
		fmt.Fprintln(os.Stderr, err)
	} else {
		code = m.Run()
	}
	os.RemoveAll(dir)
	os.Exit(code)
}

// startServer starts an SFTP server with an in-memory file system, which
// testUser logs in to with testPassword or with clientKey if it is set.
func startServer(t *testing.T, ln net.Listener, keys []ssh.Signer, clientKey ssh.Signer, hooks sshfront.Hooks) *sshfront.Server {
	t.Helper()
	user := sshfront.User{Name: testUser, Password: testPassword}
	if clientKey != nil {
		user.AuthorizedKeys = []ssh.PublicKey{clientKey.PublicKey()}
	}
	srv, err := sshfront.New(sshfront.Config{
		HostKeys: keys,
		Users:    []sshfront.User{user},
		Handler:  inMemorySFTP(sftp.InMemHandler()),
		Hooks:    hooks,
		Logger:   slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Close()
		if err := <-served; !errors.Is(err, sshfront.ErrServerClosed) {
			t.Errorf("Serve returned %v, want ErrServerClosed", err)
		}
	})
	return srv
}

// listen returns a listener on a free port on the loopback address.
func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	return ln
}

// startKeyboardInteractiveServer starts an SFTP server that offers only
// keyboard-interactive login, which asks for testPassword, and returns its
// address.
func startKeyboardInteractiveServer(t *testing.T) string {
	t.Helper()
	return startSSHServer(t, &ssh.ServerConfig{
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := challenge("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) != 1 || answers[0] != testPassword {
				return nil, errors.New("wrong password")
			}
			return nil, nil
		},
	}, nil)
}

// startLegacyServer starts an SFTP server that offers only the key
// exchanges, ciphers and MACs that golang.org/x/crypto/ssh marks as
// insecure, which testUser logs in to with testPassword, and returns its
// address.
func startLegacyServer(t *testing.T) string {
	t.Helper()
	insecure := ssh.InsecureAlgorithms()
	cfg := passwordLogin()
	cfg.Config = ssh.Config{KeyExchanges: insecure.KeyExchanges, Ciphers: insecure.Ciphers, MACs: insecure.MACs}
	return startSSHServer(t, cfg, nil)
}

// startSHA1OnlyServer starts an SFTP server, which testUser logs in to with
// testPassword, whose only host key is an RSA key that signs with SHA-1
// ssh-rsa alone, and returns its address and key.
func startSHA1OnlyServer(t *testing.T) (string, ssh.Signer) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	signer, err = ssh.NewSignerWithAlgorithms(signer.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	cfg := passwordLogin()
	cfg.AddHostKey(signer)
	return serveSSHOn(t, cfg, nil), signer
}

// startNoisyServer starts an SFTP server, which testUser logs in to with
// testPassword, that writes size bytes to the stderr of each SFTP session
// before it serves SFTP, and returns its address.
func startNoisyServer(t *testing.T, size int) string {
	t.Helper()
	handler := sftp.InMemHandler()
	return startSSHServer(t, passwordLogin(), func(channel ssh.Channel) {
		if _, err := channel.Stderr().Write(make([]byte, size)); err == nil {
			_ = inMemorySFTP(handler)(context.Background(), nil, channel)
		}
	})
}

// passwordLogin returns the configuration of a server that testUser logs
// in to with testPassword.
func passwordLogin() *ssh.ServerConfig {
	return &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if string(password) != testPassword {
				return nil, errors.New("wrong password")
			}
			return nil, nil
		},
	}
}

// startSSHServer starts an SSH server with the first of hostKeys, which
// logs users in as cfg says and runs subsystem on the channel of each sftp
// subsystem it starts, and returns its address. A nil subsystem serves SFTP
// from an in-memory file system.
func startSSHServer(t *testing.T, cfg *ssh.ServerConfig, subsystem func(ssh.Channel)) string {
	t.Helper()
	cfg.AddHostKey(hostKeys[0])
	return serveSSHOn(t, cfg, subsystem)
}

// serveSSHOn is startSSHServer for a cfg that has its host keys already.
func serveSSHOn(t *testing.T, cfg *ssh.ServerConfig, subsystem func(ssh.Channel)) string {
	t.Helper()
	if subsystem == nil {
		handler := sftp.InMemHandler()
		subsystem = func(channel ssh.Channel) { _ = inMemorySFTP(handler)(context.Background(), nil, channel) }
	}
	ln := listen(t)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSH(conn, cfg, subsystem)
		}
	}()
	return ln.Addr().String()
}

func serveSSH(conn net.Conn, cfg *ssh.ServerConfig, subsystem func(ssh.Channel)) {
	defer conn.Close()
	_, channels, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range channelRequests {
				isSubsystem := req.Type == "subsystem"
				if err := req.Reply(isSubsystem, nil); err == nil && isSubsystem {
					go subsystem(channel)
				}
			}
		}()
	}
}

func inMemorySFTP(handler sftp.Handlers) sshfront.Handler {
	return func(_ context.Context, _ *sshfront.Conn, channel io.ReadWriteCloser) error {
		err := sftp.NewRequestServer(channel, handler).Serve()
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
}

func newKey(t *testing.T) ssh.Signer {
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

func publicKeys(signers []ssh.Signer) []ssh.PublicKey {
	keys := make([]ssh.PublicKey, len(signers))
	for i, s := range signers {
		keys[i] = s.PublicKey()
	}
	return keys
}

func fingerprints(keys []ssh.PublicKey) []string {
	prints := make([]string, len(keys))
	for i, key := range keys {
		prints[i] = ssh.FingerprintSHA256(key)
	}
	return prints
}
