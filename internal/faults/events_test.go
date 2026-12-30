package faults_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

var (
	slowLogin = sftpproxy.Delay{When: sftpproxy.Before, Duration: 3 * time.Second}
	hangUp    = sftpproxy.Drop{When: sftpproxy.Before}
)

func TestConnectionEventsMatchTheirOwnRules(t *testing.T) {
	var logs bytes.Buffer
	e := newLoggedEngine(t, slog.New(slog.NewTextHandler(&logs, nil)),
		faults.Rule{ID: "second-connect", Match: faults.Match{Operations: ops(faults.Connect), Only: 2}, Action: slowLogin},
		faults.Rule{ID: "partner-login", MaxTriggers: 1, Match: faults.Match{Operations: ops(faults.Authenticate), User: "partner"}, Action: hangUp},
		failOn("stats", stat),
	)
	if got := e.Connect().Action; got != nil {
		t.Errorf("the first connect got %#v, want nothing", got)
	}
	if got := e.Connect().Action; unreleased(got) != slowLogin {
		t.Errorf("the second connect got %#v, want %#v", got, slowLogin)
	}
	if got := e.Authenticate("test").Action; got != nil {
		t.Errorf("another user's login got %#v, want nothing", got)
	}
	if got := e.Authenticate("partner").Action; got != hangUp {
		t.Errorf("the partner's login got %#v, want %#v", got, hangUp)
	}
	if got := e.Authenticate("partner").Action; got != nil {
		t.Errorf("the partner's second login got %#v, want nothing once max_triggers is used up", got)
	}
	if got := e.Decide("partner", on(&sftpwire.Stat{}, "/f")).Action; got != failure {
		t.Errorf("a stat got %#v, want the rule for stats", got)
	}

	want := map[string]faults.Counts{
		"second-connect": {Matched: 2, Selected: 1, Fired: 1},
		"partner-login":  {Matched: 2, Selected: 1, Fired: 1},
		"stats":          {Matched: 1, Selected: 1, Fired: 1},
	}
	for id, counts := range e.Rules().Counts {
		if counts != want[id] {
			t.Errorf("rule %s counts = %+v, want %+v", id, counts, want[id])
		}
	}
	for _, line := range []string{
		"rule fired\" rule=second-connect operation=connect ordinal=2\n",
		"rule fired\" rule=partner-login operation=authenticate user=partner ordinal=1\n",
	} {
		if !strings.Contains(logs.String(), line) {
			t.Errorf("logs lack %q:\n%s", line, logs.String())
		}
	}
}

func TestRulesForConnectionEventsThatCannotApplyAreRefused(t *testing.T) {
	login := faults.Match{Operations: ops(faults.Authenticate)}
	tests := []struct {
		name string
		rule faults.Rule
		err  string
	}{
		{"file operations", faults.Rule{Match: faults.Match{Operations: ops(faults.Authenticate, faults.OpenWrite)}, Action: hangUp}, "connect and authenticate cannot share a rule with file operations"},
		{"a path", faults.Rule{Match: faults.Match{Operations: ops(faults.Authenticate), Path: faults.Location{Kind: faults.Under, Pattern: "/in"}}, Action: hangUp}, "connect and authenticate have no path"},
		{"a user at connect", faults.Rule{Match: faults.Match{Operations: ops(faults.Connect, faults.Authenticate), User: "test"}, Action: hangUp}, "connect comes before the client logs in"},
		{"a failure", faults.Rule{Match: login, Action: failure}, "connect and authenticate take a delay, close_connection, freeze_connection or listener_down, not sftpproxy.Fail"},
		{"a stall", faults.Rule{Match: login, Action: sftpproxy.Stall{Limit: time.Second}}, "not sftpproxy.Stall"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.rule.Check()
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("Check = %v, want an error about %q", err, tt.err)
			}
		})
	}
}
