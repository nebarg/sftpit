package faults_test

import (
	"log/slog"
	"testing"
	"time"

	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

var (
	failure = sftpproxy.Fail{When: sftpproxy.Before, Status: sftpwire.StatusFailure}
	denied  = sftpproxy.Fail{When: sftpproxy.Before, Status: sftpwire.StatusPermissionDenied}
	cutOff  = sftpproxy.PartialUpload{Cutoff: 1 << 20, Result: failure}
	outage  = sftpproxy.ListenerDown{Duration: 5 * time.Second}
)

var stat = faults.Match{Operations: ops(faults.Stat)}

func openFor(path string, flags uint32) sftpproxy.Request {
	return sftpproxy.Request{Packet: &sftpwire.Open{Path: path, Flags: flags}, Path: path}
}

func on(p sftpwire.Packet, path string) sftpproxy.Request {
	return sftpproxy.Request{Packet: p, Path: path}
}

func newEngine(t *testing.T, rules ...faults.Rule) *faults.Engine {
	t.Helper()
	return newLoggedEngine(t, slog.New(slog.DiscardHandler), rules...)
}

// newLoggedEngine returns an engine with rules, which logs to logger.
func newLoggedEngine(t *testing.T, logger *slog.Logger, rules ...faults.Rule) *faults.Engine {
	t.Helper()
	e := faults.New(logger)
	replace(t, e, rules...)
	return e
}

// replace replaces e's rules with rules, and returns the outages that
// begins.
func replace(t *testing.T, e *faults.Engine, rules ...faults.Rule) []faults.Outage {
	t.Helper()
	outages, err := e.Replace(rules)
	if err != nil {
		t.Fatalf("Replace: %v", err)
	}
	return outages
}

// session returns the action e decides for each request of user, without
// its rule.
func session(e *faults.Engine, user string) func(sftpproxy.Request) sftpproxy.Action {
	return func(r sftpproxy.Request) sftpproxy.Action { return e.Decide(user, r).Action }
}

// unreleased returns a without the release that the engine gives a delay,
// stall or freeze, which ends it once its rule is removed, so that it can be
// compared with the rule's own action.
func unreleased(a sftpproxy.Action) sftpproxy.Action {
	switch a := a.(type) {
	case sftpproxy.Delay:
		a.Release = nil
		return a
	case sftpproxy.Stall:
		a.Release = nil
		return a
	case sftpproxy.Freeze:
		a.Release = nil
		return a
	}
	return a
}

func failOn(id string, m faults.Match) faults.Rule {
	return faults.Rule{ID: id, Match: m, Action: failure}
}

func ops(o ...faults.Operation) []faults.Operation { return o }
