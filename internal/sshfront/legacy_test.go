package sshfront_test

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/sshfront"
)

func TestECDSAHostKeyIsTheSameAfterARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	var seen []string
	for range 2 {
		keys, err := sshfront.LoadOrCreateHostKeys(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		addr, _ := startServer(t, sshfront.Config{HostKeys: keys})
		client, err := dialWith(addr, func(cfg *ssh.ClientConfig) {
			cfg.HostKeyAlgorithms = []string{ssh.KeyAlgoECDSA256}
			cfg.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
				seen = append(seen, ssh.FingerprintSHA256(key))
				return nil
			}
		})
		if err != nil {
			t.Fatalf("login accepting only %s host keys: %v", ssh.KeyAlgoECDSA256, err)
		}
		client.Close()
	}
	if len(seen) != 2 || seen[0] != seen[1] {
		t.Errorf("ECDSA host key fingerprints across a restart = %v, want one repeated", seen)
	}
}

// legacyClients restrict a client to the algorithms that only a server with
// legacy algorithms turned on offers.
var legacyClients = []struct {
	name      string
	configure func(*ssh.ClientConfig)
}{
	{"ssh-rsa host key signature", func(cfg *ssh.ClientConfig) {
		cfg.HostKeyAlgorithms = []string{ssh.KeyAlgoRSA}
	}},
	{"diffie-hellman-group1-sha1", func(cfg *ssh.ClientConfig) {
		cfg.KeyExchanges = []string{ssh.InsecureKeyExchangeDH1SHA1}
	}},
	{"diffie-hellman-group-exchange-sha1", func(cfg *ssh.ClientConfig) {
		cfg.KeyExchanges = []string{ssh.InsecureKeyExchangeDHGEXSHA1}
	}},
	{"aes128-cbc", func(cfg *ssh.ClientConfig) {
		cfg.Ciphers = []string{ssh.InsecureCipherAES128CBC}
	}},
	{"3des-cbc", func(cfg *ssh.ClientConfig) {
		cfg.Ciphers = []string{ssh.InsecureCipherTripleDESCBC}
	}},
}

func TestLegacyAlgorithmsAreRefusedUnlessTurnedOn(t *testing.T) {
	for _, on := range []bool{false, true} {
		addr, _ := startServer(t, sshfront.Config{LegacyAlgorithms: on})
		for _, tt := range legacyClients {
			t.Run(fmt.Sprintf("%s with legacy algorithms %v", tt.name, on), func(t *testing.T) {
				client, err := dialWith(addr, tt.configure)
				if err == nil {
					client.Close()
				}
				if gotOK := err == nil; gotOK != on {
					t.Fatalf("login offering only %s: error = %v, want success %v", tt.name, err, on)
				}
			})
		}
	}
}

func TestLegacyAlgorithmsKeepModernClientsOnModernAlgorithms(t *testing.T) {
	negotiated := func(legacy bool) ssh.NegotiatedAlgorithms {
		addr, _ := startServer(t, sshfront.Config{LegacyAlgorithms: legacy})
		client := mustDial(t, addr, "test", ssh.Password(testPassword))
		return client.Conn.(ssh.AlgorithmsConnMetadata).Algorithms()
	}
	off, on := negotiated(false), negotiated(true)
	if on != off {
		t.Errorf("a default client negotiates %+v with legacy algorithms on, but %+v with them off", on, off)
	}
	insecure := ssh.InsecureAlgorithms()
	for _, got := range []struct {
		algorithm string
		insecure  []string
	}{
		{on.KeyExchange, insecure.KeyExchanges},
		{on.HostKey, insecure.HostKeys},
		{on.Read.Cipher, insecure.Ciphers},
		{on.Read.MAC, insecure.MACs},
	} {
		if slices.Contains(got.insecure, got.algorithm) {
			t.Errorf("a default client negotiated the insecure %s", got.algorithm)
		}
	}
}

func TestSHA1RSAPublicKeyLogin(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	base, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerWithAlgorithms(base.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy algorithms %v", on), func(t *testing.T) {
			addr, _ := startServer(t, sshfront.Config{
				LegacyAlgorithms: on,
				Users:            []sshfront.User{{Name: "test", AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}}},
			})
			mustDial(t, addr, "test", ssh.PublicKeys(signer))
		})
	}
}
