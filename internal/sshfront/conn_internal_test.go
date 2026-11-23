package sshfront

import (
	"errors"
	"net"
	"testing"
)

func TestANormallyClosedGateHandsOnNothing(t *testing.T) {
	server, peer := tcpPair(t)
	g := newGate(server)
	defer func() { _ = g.abort() }()

	if err := g.closeNormally(); err != nil {
		t.Fatalf("closeNormally: %v", err)
	}
	if _, err := peer.Write(make([]byte, 64*1024)); err != nil {
		t.Fatalf("peer Write: %v", err)
	}
	buf := make([]byte, 1024)
	for range 100 {
		if n, err := g.Read(buf); n != 0 || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read after a normal close = %d, %v; want 0, %v", n, err, net.ErrClosed)
		}
	}
}

// The SSH layer closes the gate as it ends, which an abort can wake it to do
// while the abort is still closing the connection itself.
func TestAGateClosedTwiceReportsOneResult(t *testing.T) {
	for _, order := range []struct {
		name          string
		first, second func(*gate) error
	}{
		{"Close then abort", (*gate).Close, (*gate).abort},
		{"abort then Close", (*gate).abort, (*gate).Close},
	} {
		t.Run(order.name, func(t *testing.T) {
			server, _ := tcpPair(t)
			g := newGate(server)
			if err := order.first(g); err != nil {
				t.Fatalf("first close: %v", err)
			}
			if err := order.second(g); err != nil {
				t.Errorf("second close = %v, want nil", err)
			}
		})
	}
}

// tcpPair returns both ends of a TCP connection on the loopback interface,
// the client's closed when the test ends.
func tcpPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	server = <-accepted
	if server == nil {
		t.Fatal("Accept failed")
	}
	return server, client
}
