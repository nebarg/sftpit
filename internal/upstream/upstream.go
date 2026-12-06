// Package upstream connects to another SFTP server, such as a staging
// server, that sftpit passes its clients' requests on to in place of
// serving its own files.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/sftpwire"
	"github.com/nebarg/sftpit/internal/sshfront"
)

// timeout bounds connecting, logging in and starting SFTP, and Connect's
// negotiation of SFTP.
const timeout = 15 * time.Second

// maxVersionLength bounds the server's VERSION packet, as sftpproxy bounds
// every packet the server sends.
const maxVersionLength = 256 * 1024

// Config says which server to connect to and how.
type Config struct {
	// Address is the server's host and port.
	Address string

	// User is the account to log in as.
	User string

	// Password logs in by password, or by keyboard-interactive if the
	// server offers only that. Exactly one of Password and Key is required.
	Password string

	// Key logs in by public key.
	Key ssh.Signer

	// HostKey is the SHA256 fingerprint of a host key the server must
	// offer. At most one of HostKey and KnownHosts can be set. With
	// neither, Connect fails with a *HostKeyError that lists the server's
	// host keys.
	HostKey string

	// KnownHosts is the path of a known_hosts file that lists the
	// server's host keys.
	KnownHosts string

	// OwnHostKeys are sftpit's own host keys. A server that offers one of
	// them is sftpit itself, and is refused.
	OwnHostKeys []ssh.PublicKey

	// LegacyAlgorithms adds the key exchanges, ciphers and MACs that
	// golang.org/x/crypto/ssh marks as insecure to those offered, and the
	// SHA-1 ssh-rsa host key signature, after the others, for servers too
	// old to negotiate anything else.
	LegacyAlgorithms bool
}

// Upstream is a server that Connect has checked: it offers a trusted host
// key, accepts the login and serves SFTP.
type Upstream struct {
	cfg     Config
	auth    []ssh.AuthMethod
	check   hostKeyCheck
	hostKey ssh.PublicKey

	// algorithms are the host key algorithms of hostKey's type, so that
	// the server offers that key again rather than another.
	algorithms []string
}

// Connect checks that the server described by cfg offers a trusted host
// key, accepts the login and negotiates SFTP version 3, and returns it for
// Open.
func Connect(ctx context.Context, cfg Config) (*Upstream, error) {
	if _, _, err := net.SplitHostPort(cfg.Address); err != nil {
		return nil, fmt.Errorf("upstream: address %q: %w", cfg.Address, err)
	}
	if cfg.User == "" {
		return nil, errors.New("upstream: no user to log in as")
	}
	auth, err := authMethods(cfg)
	if err != nil {
		return nil, err
	}
	check, err := newHostKeyCheck(cfg)
	if err != nil {
		return nil, err
	}
	u := &Upstream{cfg: cfg, auth: auth, check: check}

	var offered []ssh.PublicKey
	for _, algorithms := range hostKeyTypes(cfg.LegacyAlgorithms) {
		channel, key, err := u.open(ctx, algorithms)
		negotiation, negotiated := errors.AsType[*ssh.AlgorithmNegotiationError](err)
		switch {
		case errors.Is(err, errUntrusted):
			offered = append(offered, key)
			continue
		case negotiated && negotiation.What == "host key":
			continue
		case err != nil:
			return nil, err
		}
		u.hostKey, u.algorithms = key, algorithms
		err = negotiate(ctx, channel, cfg.Address)
		if closeErr := channel.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("upstream: close the connection to %s: %w", cfg.Address, closeErr)
		}
		if err != nil {
			return nil, err
		}
		return u, nil
	}
	if len(offered) == 0 {
		return nil, fmt.Errorf("upstream: %s offers no type of host key that sftpit supports", cfg.Address)
	}
	return nil, &HostKeyError{Address: cfg.Address, Offered: offered, reason: check.distrust}
}

// HostKey returns the server's host key that Connect trusted.
func (u *Upstream) HostKey() ssh.PublicKey {
	return u.hostKey
}

// Open connects to the server again and starts SFTP, for one client's sftp
// channel. Closing what it returns ends that connection.
func (u *Upstream) Open(ctx context.Context) (io.ReadWriteCloser, error) {
	channel, key, err := u.open(ctx, u.algorithms)
	if errors.Is(err, errUntrusted) {
		return nil, &HostKeyError{Address: u.cfg.Address, Offered: []ssh.PublicKey{key}, reason: u.check.distrust}
	}
	return channel, err
}

// open connects, offering only the given host key algorithms, and starts
// SFTP. It returns the host key the server offered, if it got that far,
// even when it fails.
func (u *Upstream) open(ctx context.Context, algorithms []string) (io.ReadWriteCloser, ssh.PublicKey, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, timeout,
		fmt.Errorf("upstream: %s did not finish logging in within %v", u.cfg.Address, timeout))
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", u.cfg.Address)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, context.Cause(ctx)
		}
		return nil, nil, fmt.Errorf("upstream: connect to %s: %w", u.cfg.Address, err)
	}
	// The SSH handshake does not watch ctx, so closing conn is what ends it.
	stop := context.AfterFunc(ctx, func() { conn.Close() })

	var offered ssh.PublicKey
	var rejected error
	cfg := &ssh.ClientConfig{
		User: u.cfg.User,
		Auth: u.auth,
		HostKeyCallback: func(host string, remote net.Addr, key ssh.PublicKey) error {
			offered = key
			rejected = u.check.verify(host, remote, key)
			return rejected
		},
		HostKeyAlgorithms: algorithms,
	}
	if u.cfg.LegacyAlgorithms {
		cfg.Config = sshfront.WithLegacyAlgorithms()
	}
	sshConn, channels, requests, err := ssh.NewClientConn(conn, u.cfg.Address, cfg)
	var channel io.ReadWriteCloser
	switch {
	case err == nil:
		channel, err = startSFTP(ssh.NewClient(sshConn, channels, requests), u.cfg.Address)
	case offered == nil && (errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)):
		err = fmt.Errorf("upstream: %s closed the connection before sftpit could log in, as a server does when too many connections are logging in to it at once: %w", u.cfg.Address, err)
	case offered == nil:
		err = fmt.Errorf("upstream: connect to %s: %w", u.cfg.Address, err)
	default:
		err = fmt.Errorf("upstream: log in to %s as %s: %w", u.cfg.Address, u.cfg.User, err)
	}
	if err == nil && stop() {
		return channel, offered, nil
	}
	conn.Close()
	switch {
	case ctx.Err() != nil:
		return nil, offered, context.Cause(ctx)
	case rejected != nil:
		return nil, offered, rejected
	}
	return nil, offered, err
}

// channel is an SFTP session on its own connection.
type channel struct {
	io.Reader
	io.Writer
	client *ssh.Client
}

// Close closes the session's connection, unless the server has already
// closed it.
func (c *channel) Close() error {
	if err := c.client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// negotiate checks, within timeout, that channel answers an SFTP INIT
// with VERSION 3, as sftpproxy will ask of every session. It closes channel
// if it runs out of time.
func negotiate(ctx context.Context, channel io.ReadWriteCloser, address string) error {
	ctx, cancel := context.WithTimeoutCause(ctx, timeout,
		fmt.Errorf("upstream: %s did not answer SFTP's INIT within %v", address, timeout))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { channel.Close() })
	defer stop()
	err := exchangeVersions(channel)
	switch {
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case err != nil:
		return fmt.Errorf("upstream: start SFTP on %s: %w", address, err)
	}
	return nil
}

func exchangeVersions(channel io.ReadWriter) error {
	if _, err := channel.Write(sftpwire.AppendInit(nil, sftpwire.Init{Version: 3})); err != nil {
		return fmt.Errorf("write INIT: %w", err)
	}
	b, err := sftpwire.ReadPacket(channel, maxVersionLength)
	if err != nil {
		return fmt.Errorf("read VERSION: %w", err)
	}
	v, err := sftpwire.DecodeVersion(b)
	switch {
	case err != nil:
		return err
	case v.Version != 3:
		return fmt.Errorf("the server speaks SFTP version %d, not 3", v.Version)
	}
	return nil
}

func startSFTP(client *ssh.Client, address string) (io.ReadWriteCloser, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("upstream: open a session on %s: %w", address, err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("upstream: session on %s: %w", address, err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("upstream: session on %s: %w", address, err)
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("upstream: session on %s: %w", address, err)
	}
	// What the server writes to stderr takes up the channel's window until
	// it is read, and once that is full, SFTP replies cannot arrive. The
	// copy ends with the channel.
	go func() { _, _ = io.Copy(io.Discard, stderr) }()
	if err := session.RequestSubsystem("sftp"); err != nil {
		return nil, fmt.Errorf("upstream: start SFTP on %s: %w", address, err)
	}
	return &channel{Reader: stdout, Writer: stdin, client: client}, nil
}

func authMethods(cfg Config) ([]ssh.AuthMethod, error) {
	switch {
	case cfg.Password != "" && cfg.Key != nil:
		return nil, errors.New("upstream: give a password or a key to log in with, not both")
	case cfg.Key != nil:
		return []ssh.AuthMethod{ssh.PublicKeys(cfg.Key)}, nil
	case cfg.Password != "":
		answer := func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = cfg.Password
			}
			return answers, nil
		}
		return []ssh.AuthMethod{ssh.Password(cfg.Password), ssh.KeyboardInteractive(answer)}, nil
	}
	return nil, errors.New("upstream: no password or key to log in with")
}

// ReadKey reads a private key to log in with from the file path. A key
// that needs a passphrase is refused, since sftpit has no way to ask for
// one.
func ReadKey(path string) (ssh.Signer, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("upstream: key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if _, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
		return nil, fmt.Errorf("upstream: key %s needs a passphrase; give sftpit a copy of it without one", path)
	}
	if err != nil {
		return nil, fmt.Errorf("upstream: key %s: %w", path, err)
	}
	return signer, nil
}
