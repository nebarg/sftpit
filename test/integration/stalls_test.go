package integration

import (
	"strings"
	"testing"
	"time"

	"github.com/nebarg/sftpit/internal/config"
)

// TestOpenSSHUntilAStallIsReleased stalls OpenSSH's listing and releases it
// after its keepalives would have given up on a frozen connection, about
// 2.6 s, and releases a frozen connection before they do.
func TestOpenSSHUntilAStallIsReleased(t *testing.T) {
	t.Parallel()
	sftpPath := openSSHOrSkip(t)
	tests := []struct {
		name string
		do   string
		hold time.Duration
		// listed reports that the listing completes once released, as it
		// does only for a stall.
		listed bool
	}{
		// The SSH layer keeps answering keepalives, so only an operation
		// timeout could end a stall.
		{"stall", "hold", 4 * time.Second, true},
		{"freeze", "freeze", 500 * time.Millisecond, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs capturedLog
			// Only the listing's first request, its OPENDIR, since its
			// READDIRs would otherwise each stall in turn.
			srv := startFaults(t, logs.logger(), config.Fault{Name: "Held", Steps: []string{"list"}, Do: tt.do, Seconds: new(60.0), Only: new(uint64(1))})
			writeFile(t, srv.path("/orders.csv"), []byte("id,total\n"))
			released := make(chan time.Time, 1)
			go func() {
				deadline := time.Now().Add(10 * time.Second)
				for srv.counts("held-1").Fired == 0 && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				time.Sleep(tt.hold)
				srv.releaseStalls()
				released <- time.Now()
			}()

			out, err := openSSH(t, sftpPath, srv, t.TempDir(), "ls\n", "ServerAliveInterval=1", "ServerAliveCountMax=2")
			ended := time.Now()
			srv.waitForSessions()
			at := <-released
			if listed := err == nil && strings.Contains(string(out), "orders.csv"); listed != tt.listed {
				t.Errorf("sftp = %v with output\n%s\nwant the listing completed: %v", err, out, tt.listed)
			}
			if !strings.Contains(logs.text(), `msg="fault released"`) {
				t.Errorf("logs lack the release:\n%s", logs.text())
			}
			if d := ended.Sub(at); d < 0 || d > 2*time.Second {
				t.Errorf("sftp ended %v after the release, want soon after it", d)
			}
		})
	}
}
