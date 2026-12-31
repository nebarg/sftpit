package integration

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

// TestOpenSSHOnACutOffDownload cuts off a 4 MiB download at uploadCutoff
// with each result, in both reply orders, and checks what the server
// delivers, the download's outcome and that sftp saved only bytes below
// the cutoff.
func TestOpenSSHOnACutOffDownload(t *testing.T) {
	t.Parallel()
	data := randomBytes(4<<20 + 321)
	partial := data[:uploadCutoff]
	results := []struct {
		name   string
		result sftpproxy.Action
		// exact is set where sftp stores every byte below the cutoff, and
		// unset where it may store fewer, which are still a prefix.
		exact bool
		want  outcome
	}{
		{
			name:   "fail",
			result: sftpproxy.Fail{Status: sftpwire.StatusFailure},
			exact:  true,
			want:   refused(sftpwire.StatusFailure),
		},
		// OpenSSH's ssh exits when the server closes the connection, losing
		// data it had received but not yet passed to sftp.
		{
			name:   "drop",
			result: sftpproxy.Drop{},
			want:   lost,
		},
		// A reset can discard data the client's host had received, so
		// sftp does not reliably store it all.
		{
			name:   "reset",
			result: sftpproxy.Drop{Reset: true},
			want:   lost,
		},
	}

	for _, order := range []sftpproxy.ReplyOrder{sftpproxy.RequestOrder, sftpproxy.CompletionOrder} {
		for _, tt := range results {
			start := func(t *testing.T) *testServer {
				t.Helper()
				srv := startServer(t, proxied, sftpproxy.Options{
					Faults: faultsOf(func(r sftpproxy.Request) sftpproxy.Action {
						if open, ok := r.Packet.(*sftpwire.Open); ok && open.Flags&sftpwire.OpenWrite == 0 {
							return sftpproxy.PartialDownload{Cutoff: uploadCutoff, Result: tt.result}
						}
						return nil
					}),
					ReplyOrder: order,
				})
				writeFile(t, srv.path("/orders.csv"), data)
				return srv
			}
			name := order.String() + "/" + tt.name

			// What the server delivers, read in order one read at a time.
			if tt.name != "reset" {
				t.Run("delivered/"+name, func(t *testing.T) {
					t.Parallel()
					srv := start(t)
					c := pkgSFTPClient(t, srv, ssh.Password(testPassword))
					defer c.Close()
					f, err := c.Open("/orders.csv")
					if err != nil {
						t.Fatalf("Open: %v", err)
					}
					var got []byte
					buf := make([]byte, 32<<10)
					for {
						n, err := f.Read(buf)
						got = append(got, buf[:n]...)
						if err != nil {
							// A lost connection's error can wrap the io.EOF
							// that ended it, which is not the file's end.
							if errors.Is(err, io.EOF) && !errors.Is(err, sftp.ErrSSHFxConnectionLost) {
								t.Errorf("the download ended with EOF, want %v", tt.result)
							}
							break
						}
					}
					if !bytes.Equal(got, partial) {
						t.Errorf("the server delivered %d bytes, want the %d below the cutoff", len(got), len(partial))
					}
				})
			}

			t.Run("OpenSSH/"+name, func(t *testing.T) {
				t.Parallel()
				sftpPath := openSSHOrSkip(t)
				srv := start(t)
				work := t.TempDir()
				out, err := openSSH(t, sftpPath, srv, work, "-get /orders.csv orders.csv\n")
				if got := openSSHOutcome(out, err); got != tt.want {
					t.Errorf("the download's outcome is %s, want %s:\n%s", got, tt.want, out)
				}
				assertSavedPrefix(t, filepath.Join(work, "orders.csv"), partial, tt.exact)
				assertHolds(t, srv, "/orders.csv", data)
			})
		}
	}
}

// assertSavedPrefix checks that sftp saved the file name, holding exactly
// partial or, unless exact, a prefix of it.
func assertSavedPrefix(t *testing.T, name string, partial []byte, exact bool) {
	t.Helper()
	got, err := os.ReadFile(name)
	switch {
	case err != nil:
		t.Errorf("the client left no file: %v", err)
	case exact && !bytes.Equal(got, partial):
		t.Errorf("the client saved %d bytes, want the %d below the cutoff", len(got), len(partial))
	case !bytes.HasPrefix(partial, got):
		t.Errorf("the client saved %d bytes, which are not a prefix of the %d below the cutoff", len(got), len(partial))
	}
}
