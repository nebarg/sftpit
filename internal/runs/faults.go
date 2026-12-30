package runs

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sshfront"
)

// ErrUnknownFault reports a fault that the current run does not have.
var ErrUnknownFault = errors.New("unknown fault")

// Fault is a fault added to the current run in plain terms: its ID, which
// its rule has too, the fault with its preset and defaults filled in,
// whether it is on, how many times it has happened since it was last
// switched on, and the scenario that added it, if any.
type Fault struct {
	ID       string
	Spec     config.Fault
	On       bool
	Happened uint64
	Scenario string
}

// plainFault is a fault of a run, as the run keeps it, with the rule it
// was compiled to once, as it was added.
type plainFault struct {
	id       string
	spec     config.Fault
	rule     faults.Rule
	on       bool
	scenario string
}

// Faults returns the faults added to the current run, in the order they
// were added. It does not wait for a reset or a change of them.
func (m *Manager) Faults() []Fault {
	m.mu.Lock()
	list, counts := m.current.faults, m.current.rules.Rules().Counts
	m.mu.Unlock()
	described := make([]Fault, len(list))
	for i, f := range list {
		described[i] = describeFault(f, counts)
	}
	return described
}

// FaultNames returns the names of every fault added to the current run, by
// ID, including those since removed. A reset forgets them.
func (m *Manager) FaultNames() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.current.faultNames)
}

// Fault returns the current run's fault id, or fails with ErrUnknownFault.
func (m *Manager) Fault(id string) (Fault, error) {
	for _, f := range m.Faults() {
		if f.ID == id {
			return f, nil
		}
	}
	return Fault{}, fmt.Errorf("runs: fault %q: %w", id, ErrUnknownFault)
}

// AddFault adds spec to the current run, switched on, as a rule tried after
// those of the faults already there, and returns it. Its ID comes from its
// name. It fails with spec's error, which is config.ErrInvalidFault, if spec
// is not a fault the run can inject, and once Close has returned.
func (m *Manager) AddFault(spec config.Fault) (Fault, error) {
	// A fault that can never work is the caller's mistake, whatever the
	// run is doing.
	resolved, rule, err := spec.Compile(m.opts.Server.Users)
	if err != nil {
		return Fault{}, err
	}
	m.resetting.Lock()
	defer m.resetting.Unlock()
	if m.closed {
		return Fault{}, fmt.Errorf("runs: add a fault: %w", sshfront.ErrServerClosed)
	}
	current := m.active()
	f := newPlainFault(current.newFaultID(resolved.Name), resolved, rule, "")
	if err := m.replaceFaults(current, append(slices.Clone(current.faults), f)); err != nil {
		return Fault{}, err
	}
	return m.Fault(f.id)
}

// SwitchFault switches the current run's fault id on or off, and returns
// it. A fault switched off is not tried until it is switched on again, and
// then counts its times from zero. It fails once Close has returned.
func (m *Manager) SwitchFault(id string, on bool) (Fault, error) {
	m.resetting.Lock()
	defer m.resetting.Unlock()
	if m.closed {
		return Fault{}, fmt.Errorf("runs: switch a fault: %w", sshfront.ErrServerClosed)
	}
	current := m.active()
	i := slices.IndexFunc(current.faults, func(f plainFault) bool { return f.id == id })
	if i < 0 {
		return Fault{}, fmt.Errorf("runs: fault %q: %w", id, ErrUnknownFault)
	}
	next := slices.Clone(current.faults)
	next[i].on = on
	if err := m.replaceFaults(current, next); err != nil {
		return Fault{}, err
	}
	return m.Fault(id)
}

// RemoveFault removes the current run's fault id. It fails once Close has
// returned.
func (m *Manager) RemoveFault(id string) error {
	m.resetting.Lock()
	defer m.resetting.Unlock()
	if m.closed {
		return fmt.Errorf("runs: remove a fault: %w", sshfront.ErrServerClosed)
	}
	current := m.active()
	i := slices.IndexFunc(current.faults, func(f plainFault) bool { return f.id == id })
	if i < 0 {
		return fmt.Errorf("runs: fault %q: %w", id, ErrUnknownFault)
	}
	return m.replaceFaults(current, slices.Delete(slices.Clone(current.faults), i, i+1))
}

// RemoveFaults removes every fault added to the current run. It fails once
// Close has returned.
func (m *Manager) RemoveFaults() error {
	m.resetting.Lock()
	defer m.resetting.Unlock()
	if m.closed {
		return fmt.Errorf("runs: remove the faults: %w", sshfront.ErrServerClosed)
	}
	return m.replaceFaults(m.active(), nil)
}

// replaceFaults replaces the faults of current, the current run, with next,
// and its rules with those of the ones that are on, and takes the server down
// for those that start by doing so. If that fails, current keeps its faults
// and rules. next must not be changed once passed, since readers may hold it.
// The caller holds resetting.
func (m *Manager) replaceFaults(current *activeRun, next []plainFault) error {
	var rules []faults.Rule
	for _, f := range next {
		if f.on {
			rules = append(rules, f.rule)
		}
	}
	m.mu.Lock()
	outages, err := current.rules.Replace(rules)
	if err == nil {
		current.faults = next
		for _, f := range next {
			current.faultNames[f.id] = f.spec.Name
		}
	}
	m.mu.Unlock()
	if err != nil {
		return err
	}
	for _, o := range outages {
		described := sftpproxy.Describe(o.Down, "timer")
		m.logger.Info("injected fault", described.Attrs()...)
		current.events.Record(events.Event{Kind: events.FaultInjected, Rule: o.Rule, Fault: described.Fault()})
		m.srv.Down(o.Down.Duration)
	}
	return nil
}

// newPlainFault returns spec, resolved and compiled to rule, as the fault
// id, switched on, that the scenario added, if any.
func newPlainFault(id string, spec config.Fault, rule faults.Rule, scenario string) plainFault {
	rule.ID = id
	return plainFault{id: id, spec: spec, rule: rule, on: true, scenario: scenario}
}

var notID = regexp.MustCompile(`[^a-z0-9]+`)

// newFaultID returns an ID for a new fault named name: its name in lowercase
// letters, digits and -, and a number no other fault of the run has had. The
// caller holds resetting.
func (a *activeRun) newFaultID(name string) string {
	a.lastFault++
	base := cmp.Or(strings.Trim(notID.ReplaceAllString(strings.ToLower(name), "-"), "-"), "fault")
	return base + "-" + strconv.Itoa(a.lastFault)
}

func describeFault(f plainFault, counts map[string]faults.Counts) Fault {
	d := Fault{ID: f.id, Spec: f.spec, On: f.on, Scenario: f.scenario}
	if f.on {
		d.Happened = counts[f.id].Fired
	}
	return d
}
