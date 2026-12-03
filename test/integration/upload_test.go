package integration

import (
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

// TestOpenSSHPartialUploadsKeepTheBytesBelowTheCutoff cuts off a
// pipelined upload, in both reply orders, and checks that exactly the bytes
// below the cutoff are stored, and the upload's outcome.
func TestOpenSSHPartialUploadsKeepTheBytesBelowTheCutoff(t *testing.T) {
	t.Parallel()
	results := []struct {
		name   string
		result sftpproxy.Action
		// logged is how the server's log names the result, which tells a
		// reset from a normal close, as the client's outcome does not.
		logged string
		want   outcome
	}{
		{name: "fail", result: sftpproxy.Fail{Status: sftpwire.StatusFailure}, logged: "fault=fail", want: refused(sftpwire.StatusFailure)},
		{name: "drop", result: sftpproxy.Drop{}, logged: "mode=fin", want: lost},
		{name: "reset", result: sftpproxy.Drop{Reset: true}, logged: "mode=rst", want: lost},
	}

	data := randomBytes(4<<20 + 321)
	for _, order := range []sftpproxy.ReplyOrder{sftpproxy.RequestOrder, sftpproxy.CompletionOrder} {
		for _, r := range results {
			t.Run(order.String()+"/"+r.name, func(t *testing.T) {
				t.Parallel()
				var logs capturedLog
				srv := startServer(t, proxied, sftpproxy.Options{
					Faults:     onFirstUpload(sftpproxy.PartialUpload{Cutoff: uploadCutoff, Result: r.result}),
					ReplyOrder: order,
					Logger:     logs.logger(),
				})
				work := t.TempDir()
				writeFile(t, filepath.Join(work, "orders.csv"), data)

				got := uploadWithOpenSSH(t, srv, work)
				srv.waitForSessions()
				if got != r.want {
					t.Errorf("the upload's outcome is %s, want %s", got, r.want)
				}
				if !strings.Contains(logs.text(), r.logged) {
					t.Errorf("logs lack %q:\n%s", r.logged, logs.text())
				}
				assertHolds(t, srv, "/orders.csv", data[:uploadCutoff])
			})
		}
	}
}

// TestOpenSSHRetryStoresTheWholeFile cuts off a first upload and then
// uploads again, and checks that the retry stores the whole file.
func TestOpenSSHRetryStoresTheWholeFile(t *testing.T) {
	t.Parallel()
	results := []struct {
		name   string
		result sftpproxy.Action
	}{
		{name: "fail", result: sftpproxy.Fail{Status: sftpwire.StatusFailure}},
		{name: "drop", result: sftpproxy.Drop{}},
	}

	data := randomBytes(4<<20 + 321)
	for _, r := range results {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			srv := startServer(t, proxied, sftpproxy.Options{
				Faults: onFirstUpload(sftpproxy.PartialUpload{Cutoff: uploadCutoff, Result: r.result}),
			})
			work := t.TempDir()
			writeFile(t, filepath.Join(work, "orders.csv"), data)

			if got := uploadWithOpenSSH(t, srv, work); got == completed {
				t.Errorf("the first upload completed, want it cut off")
			}
			srv.waitForSessions()
			transferWithOpenSSH(t, srv, work, true)

			assertHolds(t, srv, "/orders.csv", data)
		})
	}
}

func uploadWithOpenSSH(t *testing.T, srv *server, work string) outcome {
	t.Helper()
	out, err := openSSH(t, openSSHOrSkip(t), srv, work, "-put orders.csv /orders.csv\n")
	return openSSHOutcome(out, err)
}

// onFirstUpload returns faults that apply action to the first OPEN of
// /orders.csv, so that a retry succeeds.
func onFirstUpload(action sftpproxy.Action) func(sftpproxy.Request) sftpproxy.Fault {
	var applied atomic.Bool
	return faultsOf(func(r sftpproxy.Request) sftpproxy.Action {
		if _, ok := r.Packet.(*sftpwire.Open); ok && r.Path == "/orders.csv" && applied.CompareAndSwap(false, true) {
			return action
		}
		return nil
	})
}

// TestOpenSSHUploadsCorruptedFiles uploads a file through each corruption,
// in both reply orders, and checks that the upload succeeds while the
// server stores exactly the corrupted file.
func TestOpenSSHUploadsCorruptedFiles(t *testing.T) {
	t.Parallel()
	data := randomBytes(4<<20 + 321)
	flipped := slices.Clone(data)
	for i := range 64 {
		flipped[corruptAt+i] ^= 1
	}
	corruptions := []struct {
		corruption sftpproxy.CorruptUpload
		want       []byte
	}{
		{
			corruption: sftpproxy.CorruptUpload{Corruption: sftpproxy.Truncate, Offset: corruptAt},
			want:       data[:corruptAt],
		},
		{
			corruption: sftpproxy.CorruptUpload{Corruption: sftpproxy.OmitRange, Offset: corruptAt, Length: 40_000},
			want:       slices.Concat(data[:corruptAt], data[corruptAt+40_000:]),
		},
		{
			corruption: sftpproxy.CorruptUpload{Corruption: sftpproxy.FlipBytes, Offset: corruptAt, Length: 64},
			want:       flipped,
		},
	}
	for _, order := range []sftpproxy.ReplyOrder{sftpproxy.RequestOrder, sftpproxy.CompletionOrder} {
		for _, tt := range corruptions {
			t.Run(order.String()+"/"+tt.corruption.Corruption.String(), func(t *testing.T) {
				t.Parallel()
				srv := startServer(t, proxied, sftpproxy.Options{
					Faults: faultsOf(func(r sftpproxy.Request) sftpproxy.Action {
						if open, ok := r.Packet.(*sftpwire.Open); ok && r.Path == "/orders.csv" && open.Flags&sftpwire.OpenWrite != 0 {
							return tt.corruption
						}
						return nil
					}),
					ReplyOrder: order,
				})
				work := t.TempDir()
				writeFile(t, filepath.Join(work, "orders.csv"), data)

				transferWithOpenSSH(t, srv, work, true)
				srv.waitForSessions()

				assertHolds(t, srv, "/orders.csv", tt.want)
			})
		}
	}
}
