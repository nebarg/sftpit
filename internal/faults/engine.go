// Package faults decides which faults to inject. An Engine applies its rules
// to each request, choosing the sftpproxy action of the first rule that
// selects it.
package faults

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/nebarg/sftpit/internal/sftpproxy"
)

// Engine applies fault rules to the requests of one run. It starts with no
// rules, and each rule counts the requests it matches from when Replace added
// it. Its methods are safe for concurrent use.
type Engine struct {
	logger *slog.Logger

	// chance draws a number from 0 up to 1 for a rule's Probability.
	chance func() float64

	mu sync.Mutex
	// rules are in the order they are tried.
	rules []*rule
	// stalls is closed to release the stalls and freezes in progress, and
	// then replaced.
	stalls chan struct{}
}

// rule is a Rule with its counts, which the engine's mu guards. Its removed
// is only ever closed, once.
type rule struct {
	Rule
	ops    []Operation
	counts Counts

	// start is when the rule was added.
	start time.Time

	// removed is closed once a change removes the rule, which ends the
	// waits it holds.
	removed chan struct{}

	// opens counts the opens of each path that a transfer's rule matched.
	opens map[string]uint64
}

// Counts are what a rule has done since it was added.
type Counts struct {
	// Matched counts the requests the rule matched.
	Matched uint64

	// Selected counts the requests the rule was chosen for. A transfer is
	// selected when its file is opened.
	Selected uint64

	// Fired counts the times the rule took effect. A transfer's fault takes
	// effect when it first changes a write or read, so a selected transfer
	// that never reaches its fault, or reaches it once MaxTriggers is used
	// up, does not count.
	Fired uint64
}

// Outage is a rule that takes the server down as it is added, with its
// action.
type Outage struct {
	Rule string
	Down sftpproxy.ListenerDown
}

// New returns an engine with no rules, which logs the faults it injects to
// logger.
func New(logger *slog.Logger) *Engine {
	return &Engine{logger: logger, chance: rand.Float64, stalls: make(chan struct{})}
}

// Check reports the first of rules that an engine cannot apply as written.
func Check(rules []Rule) error {
	ids := make(map[string]bool)
	for _, r := range rules {
		if r.ID == "" {
			return errors.New("faults: a rule has no ID")
		}
		if ids[r.ID] {
			return fmt.Errorf("faults: rule ID %q is used twice", r.ID)
		}
		ids[r.ID] = true
		if err := r.Check(); err != nil {
			return fmt.Errorf("faults: rule %q: %w", r.ID, err)
		}
	}
	return nil
}

// Replace replaces the engine's rules with rules, tried in the order given,
// all at once between two requests. It fails, changing nothing, if Check
// refuses rules.
//
// A rule with the ID and the definition of a current rule carries on as it
// was, with its counts. Any other rule starts from now. A rule that is no
// longer there ends the delays, stalls and freezes it holds at once, but a
// transfer that it selected keeps its fault, so that a download is never
// corrupted only in part.
//
// Replace returns the outages of the rules that start from now and act
// AtOnce, which count as having fired, for the caller to begin.
func (e *Engine) Replace(rules []Rule) ([]Outage, error) {
	if err := Check(rules); err != nil {
		return nil, err
	}
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	current := make(map[string]*rule, len(e.rules))
	for _, ru := range e.rules {
		current[ru.ID] = ru
	}
	// fresh are the rules that start from now: those added, and those
	// whose definition changed.
	var next, fresh []*rule
	var added, changed, kept []string
	for _, r := range rules {
		old := current[r.ID]
		delete(current, r.ID)
		if old != nil && reflect.DeepEqual(old.Rule, r) {
			next = append(next, old)
			kept = append(kept, r.ID)
			continue
		}
		if old != nil {
			close(old.removed)
			changed = append(changed, r.ID)
		} else {
			added = append(added, r.ID)
		}
		ru := newRule(r, now)
		next = append(next, ru)
		fresh = append(fresh, ru)
	}
	removed := slices.Sorted(maps.Keys(current))
	for _, ru := range current {
		close(ru.removed)
	}
	e.rules = next
	e.logger.Info("rules changed", "added", added, "changed", changed, "removed", removed, "kept", kept)
	return e.outages(fresh), nil
}

func newRule(r Rule, start time.Time) *rule {
	return &rule{
		Rule:    r,
		ops:     r.selectedAt(),
		start:   start,
		removed: make(chan struct{}),
		opens:   make(map[string]uint64),
	}
}

// outages fires those of rules that act AtOnce, and returns their outages.
// e.mu must be held.
func (e *Engine) outages(rules []*rule) []Outage {
	var outages []Outage
	for _, ru := range rules {
		if down, ok := ru.Action.(sftpproxy.ListenerDown); ok && ru.AtOnce {
			ru.counts.Matched++
			ru.counts.Selected++
			e.fire(ru, []any{"rule", ru.ID})
			outages = append(outages, Outage{Rule: ru.ID, Down: down})
		}
	}
	return outages
}

// ReleaseStalls releases every stall and freeze in progress, whichever rule
// chose it: a stalled request or reply goes on, and a frozen connection is
// closed. Those that begin later hold as usual.
func (e *Engine) ReleaseStalls() {
	e.mu.Lock()
	defer e.mu.Unlock()
	close(e.stalls)
	e.stalls = make(chan struct{})
	e.logger.Info("stalls released")
}

// Released returns the channel that the next ReleaseStalls closes, for
// sftpproxy.Options.Released, so that a stall or freeze that begins now
// waits on it.
func (e *Engine) Released() <-chan struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stalls
}

// RuleSet is an engine's rules at one moment, in the order they are tried.
// Counts holds what each rule has done so far, by rule ID.
type RuleSet struct {
	Rules  []Rule
	Counts map[string]Counts
}

// Rules returns the engine's current rules.
func (e *Engine) Rules() RuleSet {
	e.mu.Lock()
	defer e.mu.Unlock()
	set := RuleSet{Counts: make(map[string]Counts, len(e.rules))}
	for _, ru := range e.rules {
		set.Rules = append(set.Rules, ru.Rule)
		set.Counts[ru.ID] = ru.counts
	}
	return set
}

// Decide returns the action of the first rule that selects r, a request of
// user, and fires for it, with the rule, if any, for sftpproxy.Options.Faults.
// Every rule that matches r counts it, whichever rule is chosen, so which
// requests a rule selects does not depend on the rules before it.
func (e *Engine) Decide(user string, r sftpproxy.Request) sftpproxy.Fault {
	return e.decide(user, operationOf(r), r.Path)
}

// Connect returns the action of the first rule that selects a connection as
// it is accepted, before the SSH handshake, with the rule, if any: a Delay,
// Drop, Freeze or ListenerDown. The client has not logged in yet, so no rule
// for a user matches it.
func (e *Engine) Connect() sftpproxy.Fault {
	return e.decide("", Connect, "")
}

// Authenticate returns the action of the first rule that selects user's
// login as the server accepts it, before telling the client, with the rule,
// if any: a Delay, Drop, Freeze or ListenerDown.
func (e *Engine) Authenticate(user string) sftpproxy.Fault {
	return e.decide(user, Authenticate, "")
}

func (e *Engine) decide(user string, op Operation, path string) sftpproxy.Fault {
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	var chosen *rule
	var number uint64
	for _, ru := range e.rules {
		if ru.expired(now) || !ru.matches(user, op, path) {
			continue
		}
		n := ru.count(path)
		if chosen == nil && ru.selects(n) && !ru.spent() && e.fires(ru) {
			chosen, number = ru, n
		}
	}
	if chosen == nil {
		return sftpproxy.Fault{}
	}
	chosen.counts.Selected++
	attrs := []any{"rule", chosen.ID, "operation", op}
	if !op.IsEvent() {
		attrs = append(attrs, "path", path)
	}
	if user != "" {
		attrs = append(attrs, "user", user)
	}
	attrs = append(attrs, "ordinal", number)
	if chosen.isTransfer() {
		e.logger.Debug("rule selected", attrs...)
	} else {
		e.fire(chosen, attrs)
	}
	return sftpproxy.Fault{Action: chosen.action(e.reserve(chosen, attrs)), Rule: chosen.ID}
}

// fires reports whether r fires for a request it selects: always, unless r
// has a Probability.
func (e *Engine) fires(r *rule) bool {
	return r.Probability == nil || e.chance() < *r.Probability
}

// reserve returns the Reserve of a transfer that r selected, which lets the
// fault take effect if r has not used up its MaxTriggers by then, even once a
// change has removed r. It logs with attrs.
func (e *Engine) reserve(r *rule, attrs []any) func() bool {
	return func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.fire(r, attrs)
	}
}

// fire counts r taking effect, logging it with attrs, and reports true,
// unless r has used up its MaxTriggers. e.mu must be held.
func (e *Engine) fire(r *rule, attrs []any) bool {
	if r.spent() {
		e.logger.Info("rule suppressed", append(attrs, "reason", "max_triggers")...)
		return false
	}
	r.counts.Fired++
	e.logger.Info("rule fired", attrs...)
	return true
}

// expired reports whether the rule no longer applies at now.
func (r *rule) expired(now time.Time) bool {
	return r.For > 0 && now.Sub(r.start) >= r.For
}

func (r *rule) matches(user string, op Operation, path string) bool {
	return slices.Contains(r.ops, op) &&
		(r.Match.User == "" || r.Match.User == user) &&
		r.Match.Path.matches(path)
}

// count counts a request at path that the rule matched, and returns its
// number, as Match.Only counts it.
func (r *rule) count(path string) uint64 {
	r.counts.Matched++
	if !r.isTransfer() {
		return r.counts.Matched
	}
	r.opens[path]++
	return r.opens[path]
}

// selects reports whether the rule selects the request numbered n.
func (r *rule) selects(n uint64) bool {
	return r.Match.Only == 0 || r.Match.Only == n
}

// spent reports whether the rule has taken effect as often as it may.
func (r *rule) spent() bool {
	return r.MaxTriggers > 0 && r.counts.Fired >= uint64(r.MaxTriggers)
}

// action returns the rule's action for one request: a wait ends once the
// rule is removed, and a transfer's fault takes effect only if reserve lets
// it.
func (r *rule) action(reserve func() bool) sftpproxy.Action {
	switch a := r.Action.(type) {
	case sftpproxy.Delay:
		a.Release = r.removed
		return a
	case sftpproxy.Stall:
		a.Release = r.removed
		return a
	case sftpproxy.Freeze:
		a.Release = r.removed
		return a
	case sftpproxy.PartialUpload:
		a.Reserve = reserve
		return a
	case sftpproxy.PartialDownload:
		a.Reserve = reserve
		return a
	case sftpproxy.CorruptUpload:
		a.Reserve = reserve
		return a
	case sftpproxy.CorruptDownload:
		a.Reserve = reserve
		return a
	}
	return r.Action
}
