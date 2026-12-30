package integration

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

// renameBatch uploads a file under a temporary name and publishes it with a
// rename, which is where each test injects its fault. A leading "-" lets the
// batch list the directory even if the rename fails.
const renameBatch = `mkdir in
put orders.csv in/orders.part
-rename in/orders.part in/orders.csv
ls -1 in
`

// TestOpenSSHRenameFaults injects each response fault into OpenSSH's rename
// and checks its outcome and which name the file ends up under.
func TestOpenSSHRenameFaults(t *testing.T) {
	t.Parallel()
	sftpPath := openSSHOrSkip(t)
	const (
		delay = 200 * time.Millisecond
		// freeze is how long a frozen rename's connection lasts before the
		// server ends it.
		freeze = time.Second
	)
	tests := []struct {
		name   string
		action sftpproxy.Action
		want   outcome
		// renamed reports that the file ends up under its final name.
		renamed bool
	}{
		{name: "delay before", action: sftpproxy.Delay{When: sftpproxy.Before, Duration: delay}, want: completed, renamed: true},
		{name: "delay after", action: sftpproxy.Delay{When: sftpproxy.After, Duration: delay}, want: completed, renamed: true},
		{name: "fail before", action: sftpproxy.Fail{When: sftpproxy.Before, Status: sftpwire.StatusPermissionDenied}, want: refused(sftpwire.StatusPermissionDenied)},
		{name: "fail after", action: sftpproxy.Fail{When: sftpproxy.After, Status: sftpwire.StatusFailure}, want: refused(sftpwire.StatusFailure), renamed: true},
		{name: "drop before", action: sftpproxy.Drop{When: sftpproxy.Before}, want: lost},
		{name: "drop after", action: sftpproxy.Drop{When: sftpproxy.After}, want: lost, renamed: true},
		{name: "reset before", action: sftpproxy.Drop{When: sftpproxy.Before, Reset: true}, want: lost},
		{name: "reset after", action: sftpproxy.Drop{When: sftpproxy.After, Reset: true}, want: lost, renamed: true},
		{name: "freeze after", action: sftpproxy.Freeze{When: sftpproxy.After, Limit: freeze}, want: lost, renamed: true},
	}

	data := []byte("id,total\n1,9.99\n")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := startServer(t, proxied, sftpproxy.Options{Faults: faultsOf(func(r sftpproxy.Request) sftpproxy.Action {
				if _, ok := r.Packet.(*sftpwire.PosixRename); ok {
					return tt.action
				}
				return nil
			})})
			work := t.TempDir()
			writeFile(t, filepath.Join(work, "orders.csv"), data)

			start := time.Now()
			out, err := openSSH(t, sftpPath, srv, work, renameBatch)
			elapsed := time.Since(start)
			if got := openSSHOutcome(out, err); got != tt.want {
				t.Errorf("the rename's outcome is %s, want %s:\n%s", got, tt.want, out)
			}
			switch a := tt.action.(type) {
			case sftpproxy.Delay:
				if elapsed < a.Duration {
					t.Errorf("sftp finished after %v, want at least %v", elapsed, a.Duration)
				}
			case sftpproxy.Freeze:
				if elapsed < a.Limit {
					t.Errorf("sftp finished after %v, want at least %v", elapsed, a.Limit)
				}
			}

			name := "in/orders.part"
			if tt.renamed {
				name = "in/orders.csv"
			}
			assertFiles(t, readTree(t, srv.files, start), map[string][]byte{name: data})
		})
	}
}
