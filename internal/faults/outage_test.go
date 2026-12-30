package faults_test

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

func TestAnOutageAtOnceBeginsAsItsRuleIsAdded(t *testing.T) {
	var logs bytes.Buffer
	atOnce := faults.Rule{ID: "outage", MaxTriggers: 1, AtOnce: true, Action: outage}
	atRename := faults.Rule{ID: "at-rename", Match: faults.Match{Operations: ops(faults.Rename)}, Action: outage}
	e := newLoggedEngine(t, slog.New(slog.NewTextHandler(&logs, nil)))
	want := []faults.Outage{{Rule: "outage", Down: outage}}
	if got := replace(t, e, atRename, atOnce); !slices.Equal(got, want) {
		t.Errorf("adding the rules began %+v, want %+v", got, want)
	}
	if got := e.Rules().Counts["outage"]; got != (faults.Counts{Matched: 1, Selected: 1, Fired: 1}) {
		t.Errorf("counts = %+v, want the outage fired once", got)
	}
	if want := `level=INFO msg="rule fired" rule=outage`; strings.Count(logs.String(), want) != 1 {
		t.Errorf("logs lack one of %s:\n%s", want, logs.String())
	}

	// A rule that carries on does not begin its outage again, but one that
	// is changed, or removed and added back, does.
	if got := replace(t, e, atOnce); len(got) != 0 {
		t.Errorf("keeping the rule began %+v, want nothing", got)
	}
	atOnce.MaxTriggers = 0
	if got := replace(t, e, atOnce); !slices.Equal(got, want) {
		t.Errorf("changing the rule began %+v, want %+v", got, want)
	}
	replace(t, e)
	if got := replace(t, e, atOnce); !slices.Equal(got, want) {
		t.Errorf("adding the rule back began %+v, want %+v", got, want)
	}
	if got := e.Decide("test", on(&sftpwire.Stat{}, "/f")).Action; got != nil {
		t.Errorf("a stat got %#v, want nothing from an outage at once", got)
	}
}

func TestAListenerDownAtLogin(t *testing.T) {
	e := newEngine(t, faults.Rule{ID: "outage", MaxTriggers: 1, Match: faults.Match{Operations: ops(faults.Authenticate)}, Action: outage})
	if got := e.Authenticate("test").Action; got != outage {
		t.Errorf("the first login got %#v, want %#v", got, outage)
	}
	if got := e.Authenticate("test").Action; got != nil {
		t.Errorf("the second login got %#v, want nothing once max_triggers is used up", got)
	}
}

func TestOnlyAnUnconditionalOutageActsAtOnce(t *testing.T) {
	for name, rule := range map[string]faults.Rule{
		"operations":    {Match: stat, Action: outage},
		"a user":        {Match: faults.Match{User: "test"}, Action: outage},
		"a path":        {Match: faults.Match{Path: faults.Location{Kind: faults.Under, Pattern: "/in"}}, Action: outage},
		"a number":      {Match: faults.Match{Only: 2}, Action: outage},
		"a time":        {For: time.Minute, Action: outage},
		"a probability": {Probability: new(0.5), Action: outage},
	} {
		rule.AtOnce = true
		if err := rule.Check(); err == nil || !strings.Contains(err.Error(), "it takes no conditions") {
			t.Errorf("Check of an outage at once with %s = %v, want it refused", name, err)
		}
	}
	err := faults.Rule{AtOnce: true, Action: hangUp}.Check()
	if want := "only a listener_down acts at once, not sftpproxy.Drop"; err == nil || err.Error() != want {
		t.Errorf("Check of a drop at once = %v, want %q", err, want)
	}
}
