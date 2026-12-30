package server

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/testutil"
)

func TestFaultNamesOutliveTheirFaultsUntilAReset(t *testing.T) {
	srv := newServer(t, Options{})
	added, err := srv.AddFault(config.Fault{Preset: "deletes_fail"})
	if err != nil {
		t.Fatalf("AddFault: %v", err)
	}
	if _, err := srv.AddFault(config.Fault{Name: "Mine", Preset: "renames_fail"}); err != nil {
		t.Fatalf("AddFault: %v", err)
	}
	if err := srv.RemoveFaults(); err != nil {
		t.Fatalf("RemoveFaults: %v", err)
	}
	want := map[string]string{added.ID: "Deletes fail", "mine-2": "Mine"}
	if got := srv.FaultNames(); !maps.Equal(got, want) {
		t.Errorf("FaultNames = %v, want %v", got, want)
	}
	if _, err := srv.Reset(t.Context()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if got := srv.FaultNames(); len(got) != 0 {
		t.Errorf("after a reset, FaultNames = %v, want none", got)
	}
}

func TestAFaultCanBeAddedSwitchedAndRemoved(t *testing.T) {
	srv, addr := startServer(t, Options{})
	c, _ := dialSFTP(t, addr)
	put := func(name string) {
		t.Helper()
		f, err := c.Create(name)
		if err != nil {
			t.Fatalf("Create %s: %v", name, err)
		}
		f.Close()
	}
	if err := c.Mkdir("/outgoing"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	added, err := srv.AddFault(config.Fault{Preset: "deletes_fail", Folder: "/outgoing"})
	if err != nil {
		t.Fatalf("AddFault: %v", err)
	}
	if added.ID != "deletes-fail-1" || !added.On || added.Happened != 0 || added.Spec.Name != "Deletes fail" || added.Spec.Do != "refuse" {
		t.Errorf("AddFault = %+v, want deletes-fail-1, on, with the preset filled in", added)
	}
	put("/outgoing/a.csv")
	put("/b.csv")
	if err := c.Remove("/outgoing/a.csv"); !errors.Is(err, os.ErrPermission) {
		t.Errorf("a delete in /outgoing = %v, want it refused", err)
	}
	if err := c.Remove("/b.csv"); err != nil {
		t.Errorf("a delete elsewhere = %v, want it to work", err)
	}
	if got, err := srv.Fault("deletes-fail-1"); err != nil || got.Happened != 1 {
		t.Errorf("Fault = %+v, %v; want it to have happened once", got, err)
	}

	if off, err := srv.SwitchFault("deletes-fail-1", false); err != nil || off.On || off.Happened != 0 {
		t.Errorf("SwitchFault off = %+v, %v; want it off", off, err)
	}
	if err := c.Remove("/outgoing/a.csv"); err != nil {
		t.Errorf("a delete with the fault off = %v, want it to work", err)
	}
	put("/outgoing/a.csv")
	if _, err := srv.SwitchFault("deletes-fail-1", true); err != nil {
		t.Fatalf("SwitchFault on: %v", err)
	}
	if err := c.Remove("/outgoing/a.csv"); !errors.Is(err, os.ErrPermission) {
		t.Errorf("a delete with the fault on again = %v, want it refused", err)
	}
	if got, _ := srv.Fault("deletes-fail-1"); got.Happened != 1 {
		t.Errorf("after switching on, the fault has happened %d times, want 1, counted from the switch", got.Happened)
	}

	if err := srv.RemoveFault("deletes-fail-1"); err != nil {
		t.Fatalf("RemoveFault: %v", err)
	}
	if err := c.Remove("/outgoing/a.csv"); err != nil {
		t.Errorf("a delete once the fault is removed = %v, want it to work", err)
	}
	if got := srv.Faults(); len(got) != 0 {
		t.Errorf("Faults = %+v, want none", got)
	}
	for _, err := range []error{srv.RemoveFault("deletes-fail-1"), errOf(srv.SwitchFault("nope", true)), errOf(srv.Fault("nope"))} {
		if !errors.Is(err, ErrUnknownFault) {
			t.Errorf("a missing fault = %v, want ErrUnknownFault", err)
		}
	}
}

func errOf(_ Fault, err error) error { return err }

func TestAnAddedFaultIsTriedAfterTheOthers(t *testing.T) {
	srv, addr := startServer(t, Options{})
	c, _ := dialSFTP(t, addr)
	mustCreate(t, c, "/a.csv")
	for i, fault := range []config.Fault{
		{Name: "Denied", Steps: []string{"remove"}, Do: "refuse", Error: "permission_denied"},
		{Name: "Failed", Steps: []string{"remove"}, Do: "refuse", Error: "failure"},
	} {
		if _, err := srv.AddFault(fault); err != nil {
			t.Fatalf("AddFault: %v", err)
		}
		if err := c.Remove("/a.csv"); !errors.Is(err, os.ErrPermission) {
			t.Errorf("a delete with %d faults = %v, want the first to deny it", i+1, err)
		}
	}
	var got []string
	for _, f := range srv.Faults() {
		got = append(got, fmt.Sprintf("%s happened %d times", f.ID, f.Happened))
	}
	// Adding the second fault leaves the first's count as it was.
	if want := []string{"denied-1 happened 2 times", "failed-2 happened 0 times"}; !slices.Equal(got, want) {
		t.Errorf("the faults are %q, want %q", got, want)
	}
}

func TestAnOutageAtOnceBeginsAsItsFaultIsSwitchedOn(t *testing.T) {
	logs := make(messages, 64)
	srv := newServer(t, Options{Logger: slog.New(logs)})
	added, err := srv.AddFault(config.Fault{Name: "Outage", Do: "down", Seconds: new(60.0)})
	if err != nil {
		t.Fatalf("AddFault: %v", err)
	}
	if s := srv.Status(); added.Happened != 1 || s.State != StateDown {
		t.Errorf("as the outage is added, it is %+v and the status %+v, want it to have happened and the server down", added, s)
	}
	testutil.ReceiveUntil(t, logs, "injected fault")
	if got := srv.Events().Events().Events; len(got) != 1 || got[0].Kind != events.FaultInjected || got[0].Rule != added.ID || got[0].Fault.Type != events.ListenerDownFault {
		t.Errorf("events = %+v, want the outage of %s", got, added.ID)
	}

	for _, on := range []bool{false, true} {
		if _, err := srv.SwitchFault(added.ID, on); err != nil {
			t.Fatalf("SwitchFault(%t): %v", on, err)
		}
	}
	if got := srv.Events().Events().Events; len(got) != 2 {
		t.Errorf("events = %+v, want a second outage once the fault is switched back on", got)
	}
}

func TestAFaultThatCannotWorkChangesNothing(t *testing.T) {
	srv, _ := startServer(t, Options{})
	if _, err := srv.AddFault(config.Fault{Preset: "deletes_fail", User: "nobody"}); err == nil {
		t.Fatal("AddFault succeeded for an unknown user")
	} else if !errors.Is(err, config.ErrInvalidFault) {
		t.Errorf("AddFault for an unknown user = %v, want ErrInvalidFault", err)
	}
	if got := srv.Faults(); len(got) != 0 {
		t.Errorf("after a refused fault, Faults = %+v, want none", got)
	}
	if f, err := srv.AddFault(config.Fault{Preset: "deletes_fail"}); err != nil || f.ID != "deletes-fail-1" {
		t.Errorf("AddFault after a refused fault = %q, %v; want deletes-fail-1, its number not taken", f.ID, err)
	}
}

func TestFaultsCannotChangeOnceTheServerCloses(t *testing.T) {
	srv := newServer(t, Options{})
	if _, err := srv.AddFault(config.Fault{Preset: "deletes_fail"}); err != nil {
		t.Fatalf("AddFault: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	changes := map[string]func() error{
		"AddFault": func() error {
			_, err := srv.AddFault(config.Fault{Preset: "deletes_fail"})
			return err
		},
		"SwitchFault": func() error {
			_, err := srv.SwitchFault("deletes-fail-1", false)
			return err
		},
		"RemoveFault":  func() error { return srv.RemoveFault("deletes-fail-1") },
		"RemoveFaults": srv.RemoveFaults,
	}
	for name, change := range changes {
		if err := change(); !errors.Is(err, sshfront.ErrServerClosed) {
			t.Errorf("%s after Close = %v, want ErrServerClosed", name, err)
		}
	}
	if got := srv.Faults(); len(got) != 1 || !got[0].On {
		t.Errorf("after Close, Faults = %+v, want deletes-fail-1 on", got)
	}
}

func TestFaultIDsComeFromTheirNames(t *testing.T) {
	srv, _ := startServer(t, Options{})
	for _, tt := range []struct {
		fault config.Fault
		want  string
	}{
		{config.Fault{Preset: "deletes_fail"}, "deletes-fail-1"},
		{config.Fault{Preset: "deletes_fail"}, "deletes-fail-2"},
		{config.Fault{Name: "Partner B's slow week!", Preset: "slow_responses"}, "partner-b-s-slow-week-3"},
		{config.Fault{Name: "Chaos", Preset: "slow_responses"}, "chaos-4"},
		{config.Fault{Name: "!!!", Preset: "slow_responses"}, "fault-5"},
	} {
		got, err := srv.AddFault(tt.fault)
		if err != nil || got.ID != tt.want {
			t.Errorf("AddFault(%+v) = %q, %v; want %q", tt.fault, got.ID, err, tt.want)
		}
	}
}

func TestAResetRemovesTheFaults(t *testing.T) {
	srv, addr := startServer(t, Options{})
	if _, err := srv.AddFault(config.Fault{Preset: "deletes_fail"}); err != nil {
		t.Fatalf("AddFault: %v", err)
	}
	if _, err := srv.Reset(t.Context()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if got := srv.Faults(); len(got) != 0 {
		t.Errorf("after a reset, Faults = %+v, want none", got)
	}
	c, _ := dialSFTP(t, addr)
	mustCreate(t, c, "/a.csv")
	if err := c.Remove("/a.csv"); err != nil {
		t.Errorf("after a reset, a delete = %v, want it to work", err)
	}
}

func TestFaultsAndScenariosCanBeReadWhileAResetWaits(t *testing.T) {
	srv, addr := startServer(t, Options{Scenarios: testScenarios(t)})
	if _, err := srv.SwitchScenario("unreliable-light", true); err != nil {
		t.Fatalf("SwitchScenario: %v", err)
	}
	added, err := srv.AddFault(config.Fault{Preset: "deletes_fail"})
	if err != nil {
		t.Fatalf("AddFault: %v", err)
	}
	had := srv.Faults()
	free := holdSession(t, srv, addr)
	reset := make(chan error, 1)
	go func() {
		_, err := srv.Reset(t.Context())
		reset <- err
	}()
	awaitState(t, srv, StateResetting)

	// promptly calls read, failing the test if it waits for the reset.
	promptly := func(name string, read func()) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			read()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(waitTimeout):
			t.Fatalf("%s waited for the reset to end", name)
		}
	}
	var got []Fault
	promptly("Faults", func() { got = srv.Faults() })
	if !reflect.DeepEqual(got, had) {
		t.Errorf("during the reset, Faults = %+v, want %+v as before it", got, had)
	}
	var fault Fault
	promptly("Fault", func() { fault, err = srv.Fault(added.ID) })
	if err != nil || !reflect.DeepEqual(fault, added) {
		t.Errorf("during the reset, Fault = %+v, %v; want %+v", fault, err, added)
	}
	var list []Scenario
	promptly("Scenarios", func() { list, err = srv.Scenarios() })
	if err != nil {
		t.Errorf("during the reset, Scenarios: %v", err)
	}
	if i := slices.IndexFunc(list, func(s Scenario) bool { return s.Name == "unreliable-light" }); i < 0 || !list[i].On {
		t.Errorf("during the reset, Scenarios = %+v, want unreliable-light on", list)
	}

	free()
	if err := testutil.Receive(t, reset); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if got := srv.Faults(); len(got) != 0 {
		t.Errorf("after the reset, Faults = %+v, want none", got)
	}
}

// TestReadersSeeOnlyWholeChangesOfTheFaults checks that while faults are
// added, switched and removed, a scenario is turned on and off, and a
// change whose rules the engine refuses is made, a reader sees each change
// whole or not at all, and the engine's rules as of the same moment.
func TestReadersSeeOnlyWholeChangesOfTheFaults(t *testing.T) {
	srv := newServer(t, Options{Scenarios: testScenarios(t)})
	const scenario, rounds, refusedID = "unreliable-moderate", 50, "refused"
	resolved, rule, err := config.Fault{Preset: "deletes_fail"}.Compile(srv.opts.SSH.Users)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	// refused adds two faults with one ID, which the engine refuses.
	refused := func() error {
		srv.resetting.Lock()
		defer srv.resetting.Unlock()
		current := srv.active()
		f := newPlainFault(refusedID, resolved, rule, "")
		return srv.replaceFaults(current, append(slices.Clone(current.faults), f, f))
	}

	var writers sync.WaitGroup
	writers.Go(func() {
		for range rounds {
			f, err := srv.AddFault(config.Fault{Preset: "deletes_fail"})
			if err != nil {
				t.Errorf("AddFault: %v", err)
				return
			}
			if _, err := srv.SwitchFault(f.ID, false); err != nil {
				t.Errorf("SwitchFault: %v", err)
			}
			if err := srv.RemoveFault(f.ID); err != nil {
				t.Errorf("RemoveFault: %v", err)
			}
		}
	})
	writers.Go(func() {
		for range rounds {
			for _, on := range []bool{true, false} {
				if _, err := srv.SwitchScenario(scenario, on); err != nil {
					t.Errorf("SwitchScenario(%t): %v", on, err)
				}
			}
		}
	})
	writers.Go(func() {
		for range rounds {
			if err := refused(); err == nil {
				t.Error("two faults with one ID were added")
			}
		}
	})

	done := make(chan struct{})
	var readers sync.WaitGroup
	readers.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			list := srv.Faults()
			if n := len(slices.DeleteFunc(slices.Clone(list), func(f Fault) bool { return f.Scenario != scenario })); n != 0 && n != 4 {
				t.Errorf("Faults has %d of the scenario's 4 faults: %+v", n, list)
			}
			if slices.ContainsFunc(list, func(f Fault) bool { return f.ID == refusedID }) {
				t.Errorf("Faults has the refused fault: %+v", list)
			}
			if _, err := srv.Scenarios(); err != nil {
				t.Errorf("Scenarios: %v", err)
			}
		}
	})
	readers.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			srv.mu.Lock()
			list, set := srv.current.faults, srv.current.rules.Rules()
			srv.mu.Unlock()
			for _, r := range set.Rules {
				on := slices.ContainsFunc(list, func(f plainFault) bool { return f.id == r.ID && f.on })
				if !on {
					t.Errorf("rule %s is of no fault switched on: %+v", r.ID, list)
				}
			}
			for _, f := range list {
				if _, ruled := set.Counts[f.id]; ruled != f.on {
					t.Errorf("fault %s is on: %t, but has a rule: %t", f.id, f.on, ruled)
				}
			}
		}
	})
	writers.Wait()
	close(done)
	readers.Wait()
}

func mustCreate(t *testing.T, c *sftp.Client, name string) {
	t.Helper()
	f, err := c.Create(name)
	if err != nil {
		t.Fatalf("Create %s: %v", name, err)
	}
	f.Close()
}
