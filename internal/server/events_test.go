package server

import (
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/nebarg/sftpit/internal/activity"
	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

func TestEventsAreRecordedUntilAReset(t *testing.T) {
	deny := faults.Rule{ID: "deny", Match: faults.Match{Operations: []faults.Operation{faults.Stat}}, Action: sftpproxy.Fail{Status: sftpwire.StatusPermissionDenied}}
	srv, addr := startServer(t, Options{})
	withRules(t, srv, deny)
	rec := srv.Events()
	conn := dialSSH(t, addr)
	c, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatalf("sftp.NewClient: %v", err)
	}
	if _, err := c.Stat("/f"); err == nil {
		t.Error("Stat succeeded, want it denied")
	}
	c.Close()
	conn.Close()
	awaitEvent(t, rec, events.Disconnected)

	got := rec.Events().Events
	var kinds []events.Kind
	for _, e := range got {
		kinds = append(kinds, e.Kind)
	}
	want := []events.Kind{events.Connected, events.Authenticated, events.FaultInjected, events.Operation, events.Disconnected}
	if !slices.Equal(kinds, want) {
		t.Fatalf("events are %v, want %v", kinds, want)
	}
	id := got[0].Connection
	for _, e := range got[1:] {
		if e.Connection != id || e.User != testUser {
			t.Errorf("%s event of connection %d as %q, want %d as %q", e.Kind, e.Connection, e.User, id, testUser)
		}
	}
	if op := got[3]; op.Request != "SSH_FXP_STAT" || op.Path != "/f" || op.Reply != "SSH_FX_PERMISSION_DENIED" || op.Rule != "deny" {
		t.Errorf("operation = %+v, want the STAT denied by deny", op)
	}

	if _, err := srv.Reset(t.Context()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if got := srv.Events().Events().Events; len(got) != 0 {
		t.Errorf("after a reset, the events are %+v, want none", got)
	}
}

func TestStatusCountsWaitsUntilTheyEnd(t *testing.T) {
	stuck := faults.Rule{ID: "stuck", Match: faults.Match{Operations: []faults.Operation{faults.Stat}}, Action: sftpproxy.Stall{When: sftpproxy.Before, Limit: time.Minute}}
	frozen := connectRule(sftpproxy.Freeze{Limit: time.Minute})
	srv, addr := startServer(t, Options{})
	withRules(t, srv, stuck, frozen)
	rec := srv.Events()

	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer raw.Close()
	awaitEvent(t, rec, events.FaultInjected)
	if s := srv.Status(); s.Frozen != 1 || s.Stalled != 0 {
		t.Errorf("status with a frozen connection: %d stalled, %d frozen; want 0 and 1", s.Stalled, s.Frozen)
	}
	srv.ReleaseStalls()
	if e := awaitEvent(t, rec, events.FaultEnded); e.Reason != "released" || e.Rule != frozen.ID {
		t.Errorf("fault_ended = %+v, want the freeze released", e)
	}

	// Without the freeze, a client can log in and stall.
	withRules(t, srv, stuck)
	c, _ := dialSFTP(t, addr)
	go func() { _, _ = c.Stat("/") }()
	awaitFired(t, srv, "stuck", 1)
	if s := srv.Status(); s.Stalled != 1 || s.Frozen != 0 {
		t.Errorf("status with a stall: %d stalled, %d frozen; want 1 and 0", s.Stalled, s.Frozen)
	}
	withRules(t, srv)
	deadline := time.Now().Add(waitTimeout)
	for !slices.ContainsFunc(rec.Events().Events, func(e events.Event) bool {
		return e.Kind == events.FaultEnded && e.Rule == stuck.ID && e.Reason == "canceled"
	}) {
		if time.Now().After(deadline) {
			t.Fatal("the stall's cancellation was not recorded")
		}
		time.Sleep(time.Millisecond)
	}
	if s := srv.Status(); s.Stalled != 0 {
		t.Errorf("status after the stall's rule was removed: %d stalled, want 0", s.Stalled)
	}
}

// awaitEvent waits for rec's latest event of kind, which must come within
// waitTimeout.
func awaitEvent(t *testing.T, rec *events.Recorder, kind events.Kind) events.Event {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for {
		for _, e := range slices.Backward(rec.Events().Events) {
			if e.Kind == kind {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s event", kind)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestActivityKeepsApartTransfersOfOneFile(t *testing.T) {
	srv, addr := startServer(t, Options{})
	rec := srv.Events()
	conn := dialSSH(t, addr)
	first, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatalf("sftp.NewClient: %v", err)
	}
	second, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatalf("sftp.NewClient: %v", err)
	}
	w, err := first.Create("/f")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := w.Write([]byte("abcdef")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	w.Close()

	// Two downloads of /f at once in the first session, and one in the
	// second, whose request IDs and handles are the same as the first's.
	a, b, c := openFile(t, first, "/f"), openFile(t, first, "/f"), openFile(t, second, "/f")
	readBytes(t, a, 2)
	readBytes(t, b, 6)
	readBytes(t, c, 4)
	a.Close()
	b.Close()
	c.Close()
	first.Close()
	second.Close()
	conn.Close()
	awaitEvent(t, rec, events.Disconnected)

	var got []string
	for _, l := range activity.Lines(rec.Events().Events, nil) {
		if l.Kind == "download" || l.Kind == "open" {
			got = append(got, fmt.Sprintf("%s %s %d bytes, %d requests", l.Kind, l.Path, l.Bytes, len(l.Requests)))
		}
	}
	want := []string{"download /f 2 bytes, 3 requests", "download /f 6 bytes, 3 requests", "download /f 4 bytes, 3 requests"}
	if !slices.Equal(got, want) {
		t.Errorf("the downloads are %q, want %q", got, want)
	}
}

func openFile(t *testing.T, c *sftp.Client, name string) *sftp.File {
	t.Helper()
	f, err := c.Open(name)
	if err != nil {
		t.Fatalf("Open %s: %v", name, err)
	}
	return f
}

func readBytes(t *testing.T, f *sftp.File, n int) {
	t.Helper()
	if _, err := io.ReadFull(f, make([]byte, n)); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
}

func TestReleaseStallsReturnsOnceTheStatusNoLongerCountsWhatItReleased(t *testing.T) {
	stuck := faults.Rule{ID: "stuck", Match: faults.Match{Operations: []faults.Operation{faults.Stat}}, Action: sftpproxy.Stall{When: sftpproxy.Before, Limit: time.Minute}}
	frozen := connectRule(sftpproxy.Freeze{Limit: time.Minute})
	srv, addr := startServer(t, Options{})
	withRules(t, srv, stuck, frozen)

	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer raw.Close()
	awaitEvent(t, srv.Events(), events.FaultInjected)
	srv.ReleaseStalls()
	if s := srv.Status(); s.Frozen != 0 {
		t.Errorf("status right after releasing a freeze: %d frozen, want 0", s.Frozen)
	}

	withRules(t, srv, stuck)
	c, _ := dialSFTP(t, addr)
	go func() { _, _ = c.Stat("/") }()
	awaitFired(t, srv, "stuck", 1)
	srv.ReleaseStalls()
	if s := srv.Status(); s.Stalled != 0 {
		t.Errorf("status right after releasing a stall: %d stalled, want 0", s.Stalled)
	}
}
