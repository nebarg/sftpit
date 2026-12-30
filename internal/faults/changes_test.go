package faults_test

import (
	"bytes"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

func TestReplaceKeepsTheRulesThatHaveNotChanged(t *testing.T) {
	var logs bytes.Buffer
	kept := failOn("kept", faults.Match{Operations: ops(faults.Stat), Only: 2})
	edited := failOn("edited", faults.Match{Operations: ops(faults.LStat), Only: 1})
	removed := failOn("removed", faults.Match{Operations: ops(faults.Mkdir)})
	e := newLoggedEngine(t, slog.New(slog.NewTextHandler(&logs, nil)), edited, kept, removed)
	decide := session(e, "test")
	decide(on(&sftpwire.Stat{}, "/f"))
	decide(on(&sftpwire.LStat{}, "/f"))
	decide(on(&sftpwire.Mkdir{}, "/d"))

	edited.Action = denied
	added := failOn("added", faults.Match{Operations: ops(faults.Rmdir)})
	replace(t, e, added, kept, edited)
	set := e.Rules()
	var ids []string
	for _, r := range set.Rules {
		ids = append(ids, r.ID)
	}
	if want := []string{"added", "kept", "edited"}; !slices.Equal(ids, want) {
		t.Errorf("rules = %v, want %v, in the order given", ids, want)
	}
	if want := map[string]faults.Counts{"kept": {Matched: 1}, "edited": {}, "added": {}}; !maps.Equal(set.Counts, want) {
		t.Errorf("counts = %+v, want %+v", set.Counts, want)
	}

	if got := decide(on(&sftpwire.Stat{}, "/f")); got != failure {
		t.Errorf("the second stat got %#v, want the kept rule's fault for its second", got)
	}
	if got := decide(on(&sftpwire.LStat{}, "/f")); got != denied {
		t.Errorf("the second lstat got %#v, want the edited rule's fault for its first since the change", got)
	}
	if got := decide(on(&sftpwire.Mkdir{}, "/d")); got != nil {
		t.Errorf("a mkdir got %#v, want nothing from the removed rule", got)
	}
	if got := decide(on(&sftpwire.Rmdir{}, "/d")); got != failure {
		t.Errorf("an rmdir got %#v, want the added rule's fault", got)
	}
	want := `level=INFO msg="rules changed" added=[added] changed=[edited] removed=[removed] kept=[kept]`
	if !strings.Contains(logs.String(), want) {
		t.Errorf("logs lack %s:\n%s", want, logs.String())
	}
}

func TestReplaceRefusesInvalidRules(t *testing.T) {
	e := newEngine(t, failOn("r", stat))
	if _, err := e.Replace([]faults.Rule{failOn("s", stat), failOn("s", stat)}); err == nil || !strings.Contains(err.Error(), `rule ID "s" is used twice`) {
		t.Errorf("Replace with a repeated ID = %v, want it refused", err)
	}
	if got := e.Decide("test", on(&sftpwire.Stat{}, "/f")); got.Rule != "r" {
		t.Errorf("a stat got %+v, want the rule from before the refused change", got)
	}
	replace(t, e)
	if got := e.Decide("test", on(&sftpwire.Stat{}, "/f")); got.Action != nil || len(e.Rules().Rules) != 0 {
		t.Errorf("a stat got %+v with rules %+v, want no rules after a change to none", got, e.Rules())
	}
}

func TestReleaseStallsReleasesOnlyThoseInProgress(t *testing.T) {
	var logs bytes.Buffer
	stall := sftpproxy.Stall{When: sftpproxy.Before, Limit: time.Minute}
	e := newLoggedEngine(t, slog.New(slog.NewTextHandler(&logs, nil)), faults.Rule{ID: "stuck", Match: stat, Action: stall})
	if got := session(e, "test")(on(&sftpwire.Stat{}, "/f")); unreleased(got) != stall {
		t.Errorf("a stat got %#v, want the stall", got)
	}
	inProgress := e.Released()
	e.ReleaseStalls()
	if !closed(inProgress) {
		t.Error("ReleaseStalls left the stalls in progress held")
	}
	later := e.Released()
	if closed(later) {
		t.Error("a stall that begins after ReleaseStalls is released at once")
	}
	e.ReleaseStalls()
	if !closed(later) {
		t.Error("a second ReleaseStalls left the stalls then in progress held")
	}
	if want := `level=INFO msg="stalls released"`; strings.Count(logs.String(), want) != 2 {
		t.Errorf("logs lack two of %s:\n%s", want, logs.String())
	}
}

func TestARemovedRuleReleasesItsWaits(t *testing.T) {
	kept := faults.Rule{ID: "kept", Match: stat, Action: sftpproxy.Delay{Duration: time.Minute}}
	edited := faults.Rule{ID: "edited", Match: faults.Match{Operations: ops(faults.Rmdir)}, Action: sftpproxy.Delay{Duration: time.Minute}}
	e := newEngine(t, kept, edited,
		faults.Rule{ID: "slow", Match: faults.Match{Operations: ops(faults.Mkdir)}, Action: sftpproxy.Delay{Duration: time.Minute}},
		faults.Rule{ID: "stuck", Match: faults.Match{Operations: ops(faults.Remove)}, Action: sftpproxy.Stall{When: sftpproxy.After, Limit: time.Minute}},
		faults.Rule{ID: "frozen", Match: faults.Match{Operations: ops(faults.LStat)}, Action: sftpproxy.Freeze{Limit: time.Minute}},
		faults.Rule{ID: "slow-login", Match: faults.Match{Operations: ops(faults.Authenticate)}, Action: sftpproxy.Delay{Duration: time.Minute}},
	)
	decide := session(e, "test")
	keeps := decide(on(&sftpwire.Stat{}, "/f")).(sftpproxy.Delay).Release
	waits := map[string]<-chan struct{}{
		"the delay of an edited rule": decide(on(&sftpwire.Rmdir{}, "/d")).(sftpproxy.Delay).Release,
		"a delay":                     decide(on(&sftpwire.Mkdir{}, "/d")).(sftpproxy.Delay).Release,
		"a stall":                     decide(on(&sftpwire.Remove{}, "/f")).(sftpproxy.Stall).Release,
		"a freeze":                    decide(on(&sftpwire.LStat{}, "/f")).(sftpproxy.Freeze).Release,
		"a login's delay":             e.Authenticate("test").Action.(sftpproxy.Delay).Release,
	}
	edited.Action = sftpproxy.Delay{Duration: time.Hour}
	replace(t, e, kept, edited)
	for name, release := range waits {
		if !closed(release) {
			t.Errorf("%s was not released once its rule was removed", name)
		}
	}
	if closed(keeps) {
		t.Error("the delay of a rule that carries on was released")
	}
}

// closed reports whether c is closed.
func closed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func TestATransferKeepsTheFaultOfARemovedRule(t *testing.T) {
	e := newEngine(t,
		faults.Rule{ID: "cut", Match: faults.Match{Operations: ops(faults.Write)}, Action: cutOff},
		faults.Rule{ID: "corrupt", Match: faults.Match{Operations: ops(faults.Read)}, Action: sftpproxy.CorruptDownload{Corruption: sftpproxy.Truncate}},
	)
	decide := session(e, "test")
	transfers := map[string]func() bool{
		"a partial upload":   decide(openFor("/w", sftpwire.OpenWrite)).(sftpproxy.PartialUpload).Reserve,
		"a corrupt download": decide(openFor("/r", sftpwire.OpenRead)).(sftpproxy.CorruptDownload).Reserve,
	}
	replace(t, e)
	for name, reserve := range transfers {
		if !reserve() {
			t.Errorf("%s that a removed rule selected lost its fault", name)
		}
	}
}
