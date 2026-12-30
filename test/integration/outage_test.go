package integration

import (
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nebarg/sftpit/internal/config"
)

// TestOpenSSHOutages takes the server down, closing OpenSSH's connection,
// at a login and after a request. A connection during the outage is
// refused, and a session after it succeeds.
func TestOpenSSHOutages(t *testing.T) {
	t.Parallel()
	sftpPath := openSSHOrSkip(t)

	const outage = 1500 * time.Millisecond
	tests := []struct {
		name  string
		fault config.Fault
		batch string
		// stored is the file the first connection leaves, if any.
		stored string
	}{
		{
			name:  "at the first login",
			fault: config.Fault{Name: "Outage", Steps: []string{"authenticate"}, Do: "down", Seconds: new(outage.Seconds()), First: new(uint64(1))},
			batch: "ls\n",
		},
		{
			name:   "after a rename",
			fault:  config.Fault{Name: "Outage", Steps: []string{"rename"}, Do: "down", Seconds: new(outage.Seconds()), After: true},
			batch:  "put orders.csv orders.csv.part\nrename orders.csv.part orders.csv\n",
			stored: "/orders.csv",
		},
	}
	data := randomBytes(2 << 20)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs capturedLog
			srv := startFaults(t, logs.logger(), tt.fault)
			work := t.TempDir()
			writeFile(t, filepath.Join(work, "orders.csv"), data)

			first := make(chan sftpResult, 1)
			cmd := openSSHCommand(t, sftpPath, srv, work, tt.batch)
			go func() {
				out, err := cmd.CombinedOutput()
				first <- sftpResult{out, err}
			}()
			assertRefused(t, srv.addr, awaitOutage(t, srv))
			if r := <-first; r.err == nil {
				t.Errorf("the first sftp succeeded, want the outage to end it:\n%s", r.out)
			}
			awaitListening(t, srv)
			if out, err := openSSH(t, sftpPath, srv, work, "ls\n"); err != nil {
				t.Errorf("sftp after the outage failed: %v\n%s", err, out)
			}
			srv.waitForSessions()

			if tt.stored != "" {
				assertHolds(t, srv, tt.stored, data)
			}
			if got := srv.counts("outage-1").Fired; got != 1 {
				t.Errorf("the outage fired %d times, want once", got)
			}
			if !strings.Contains(logs.text(), "fault=listener_down") || !strings.Contains(logs.text(), "duration=1.5s close_existing=true") {
				t.Errorf("logs lack the outage:\n%s", logs.text())
			}
		})
	}
}

type sftpResult struct {
	out []byte
	err error
}

// awaitOutage waits for srv to go down, and returns when it will be up
// again.
func awaitOutage(t *testing.T, srv *testServer) time.Time {
	t.Helper()
	deadline := time.Now().Add(clientTimeout)
	for {
		if until, down := srv.sftpit.SSH().Outage(); down {
			return until
		}
		if time.Now().After(deadline) {
			t.Fatal("the server did not go down")
		}
		time.Sleep(time.Millisecond)
	}
}

// awaitListening waits for srv's outage to end and for it to accept
// connections again.
func awaitListening(t *testing.T, srv *testServer) {
	t.Helper()
	deadline := time.Now().Add(clientTimeout)
	for {
		if _, down := srv.sftpit.SSH().Outage(); !down {
			conn, err := net.Dial("tcp", srv.addr)
			if err == nil {
				conn.Close()
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the server did not listen again after its outage")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// assertRefused fails the test unless a connection to addr is refused before
// deadline. A connection reset before the peer sends anything, as it connects
// or after, is tried again: a child process this test binary forked before
// the listener closed holds a copy of it until the child execs, so the kernel
// can take a connection that the server never accepts, and resets it once
// the copy closes.
func assertRefused(t *testing.T, addr string, deadline time.Time) {
	t.Helper()
	for {
		conn, err := net.Dial("tcp", addr)
		if errors.Is(err, syscall.ECONNREFUSED) {
			return
		}
		var read []byte
		if err == nil {
			read, err = readUntilReset(conn, deadline)
		}
		if !errors.Is(err, syscall.ECONNRESET) || len(read) > 0 || time.Now().After(deadline) {
			t.Errorf("a connection during the outage read %q and ended with %v, want it refused", read, err)
			return
		}
	}
}

// readUntilReset reads conn until it fails or deadline passes, closes it, and
// returns what it read and the error that ended the read.
func readUntilReset(conn net.Conn, deadline time.Time) ([]byte, error) {
	defer conn.Close()
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	return io.ReadAll(conn)
}
