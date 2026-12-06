package upstream

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// hostKeyTypes returns the host key algorithms of each type of key, to offer
// one type at a time. A server offers only one of its host keys in a
// handshake, so a trusted key of another type is found by asking again. The
// SHA-1 ssh-rsa signature is last of the RSA ones, and only if legacy is
// set.
func hostKeyTypes(legacy bool) [][]string {
	rsa := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	if legacy {
		rsa = append(rsa, ssh.KeyAlgoRSA)
	}
	return [][]string{
		{ssh.KeyAlgoED25519},
		{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521},
		rsa,
	}
}

// errUntrusted is returned by a hostKeyCheck for a key it does not trust.
var errUntrusted = errors.New("upstream: untrusted host key")

// HostKeyError reports that the server offered no host key that sftpit
// was told to trust.
type HostKeyError struct {
	Address string

	// Offered are the host keys the server offered.
	Offered []ssh.PublicKey

	reason string
}

func (e *HostKeyError) Error() string {
	keys := make([]string, len(e.Offered))
	for i, key := range e.Offered {
		keys[i] = key.Type() + " " + ssh.FingerprintSHA256(key)
	}
	return fmt.Sprintf("upstream: %s; it offered %s", e.reason, strings.Join(keys, ", "))
}

// hostKeyCheck decides which of a server's host keys to trust.
type hostKeyCheck struct {
	trusts ssh.HostKeyCallback
	own    []ssh.PublicKey

	// distrust says why no key the server offered was trusted.
	distrust string
}

func newHostKeyCheck(cfg Config) (hostKeyCheck, error) {
	check := hostKeyCheck{own: cfg.OwnHostKeys}
	switch {
	case cfg.HostKey != "" && cfg.KnownHosts != "":
		return check, errors.New("upstream: give a host key or a known_hosts file to check the server against, not both")
	case cfg.HostKey != "":
		if !IsFingerprint(cfg.HostKey) {
			return check, fmt.Errorf("upstream: host key %q is not a SHA256 fingerprint, which is SHA256: followed by 43 characters", cfg.HostKey)
		}
		check.trusts = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != cfg.HostKey {
				return errUntrusted
			}
			return nil
		}
		check.distrust = fmt.Sprintf("%s has no host key %s", cfg.Address, cfg.HostKey)
	case cfg.KnownHosts != "":
		known, err := knownhosts.New(cfg.KnownHosts)
		if err != nil {
			return check, fmt.Errorf("upstream: known_hosts: %w", err)
		}
		check.trusts = func(host string, remote net.Addr, key ssh.PublicKey) error {
			err := known(host, remote, key)
			_, unknown := errors.AsType[*knownhosts.KeyError](err)
			_, revoked := errors.AsType[*knownhosts.RevokedError](err)
			if unknown || revoked {
				return errUntrusted
			}
			return err
		}
		check.distrust = fmt.Sprintf("%s lists none of the host keys of %s", cfg.KnownHosts, cfg.Address)
	default:
		check.trusts = func(string, net.Addr, ssh.PublicKey) error { return errUntrusted }
		check.distrust = "no host key to check " + cfg.Address + " against"
	}
	return check, nil
}

// verify is an ssh.HostKeyCallback that accepts only a trusted key, and
// refuses sftpit's own keys before that, since a server that offers one is
// sftpit itself.
func (c hostKeyCheck) verify(host string, remote net.Addr, key ssh.PublicKey) error {
	for _, own := range c.own {
		if bytes.Equal(own.Marshal(), key.Marshal()) {
			return fmt.Errorf("upstream: %s offered sftpit's own host key %s, so it is sftpit itself", host, ssh.FingerprintSHA256(key))
		}
	}
	return c.trusts(host, remote, key)
}

// IsFingerprint reports whether s is a SHA256 fingerprint of a key, as
// ssh.FingerprintSHA256 writes one.
func IsFingerprint(s string) bool {
	hash, ok := strings.CutPrefix(s, "SHA256:")
	if !ok {
		return false
	}
	sum, err := base64.RawStdEncoding.DecodeString(hash)
	return err == nil && len(sum) == 32
}
