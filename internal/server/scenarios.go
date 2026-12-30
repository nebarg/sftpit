package server

import (
	"fmt"
	"slices"

	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/sshfront"
)

// Scenario is a scenario that can be turned on, and whether it is on: whether
// the server has any of the faults it added.
type Scenario struct {
	config.NamedScenario
	On bool
}

// Scenarios returns every scenario, as config.Scenarios.List gives them,
// with whether each is on. It does not wait for a reset or a change of the
// faults.
func (s *Server) Scenarios() ([]Scenario, error) {
	s.scenarioFiles.Lock()
	defer s.scenarioFiles.Unlock()
	listed, err := s.opts.Scenarios.List()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	have := s.current.faults
	s.mu.Unlock()
	list := make([]Scenario, len(listed))
	for i, named := range listed {
		list[i] = Scenario{NamedScenario: named, On: isOn(have, named.Name)}
	}
	return list, nil
}

// SwitchScenario turns the scenario name on or off, and returns it. Turning
// it on adds its faults, switched on, after the other faults, in place of any
// it added before; turning it off removes them. It fails as
// config.Scenarios.Get does for a name that no valid scenario has, and once
// Close has returned.
func (s *Server) SwitchScenario(name string, on bool) (Scenario, error) {
	s.resetting.Lock()
	defer s.resetting.Unlock()
	if s.closed {
		return Scenario{}, fmt.Errorf("server: switch a scenario: %w", sshfront.ErrServerClosed)
	}
	current := s.active()
	named, err := s.opts.Scenarios.Get(name)
	// A scenario whose file has gone, or no longer holds a valid scenario,
	// can still be turned off. Only a saved scenario can lose its file.
	if err != nil && (on || !isOn(current.faults, name)) {
		return Scenario{}, err
	}
	if err != nil {
		named.Source = config.Saved
	}
	named.Name = name
	var specs []config.Fault
	if on {
		specs = named.Scenario.Faults
	}
	if err := s.setScenarioFaults(current, name, specs); err != nil {
		return Scenario{}, err
	}
	return Scenario{NamedScenario: named, On: on}, nil
}

// SaveScenario saves sc as the scenario name, as config.Scenarios.Save
// does, and returns it. If it is on, its faults are replaced with sc's.
func (s *Server) SaveScenario(name string, sc config.Scenario) (Scenario, error) {
	s.resetting.Lock()
	defer s.resetting.Unlock()
	s.scenarioFiles.Lock()
	defer s.scenarioFiles.Unlock()
	saved, err := s.opts.Scenarios.Save(name, sc)
	if err != nil {
		return Scenario{}, err
	}
	current := s.active()
	on := isOn(current.faults, name)
	if on && !s.closed {
		if err := s.setScenarioFaults(current, name, sc.Faults); err != nil {
			return Scenario{}, err
		}
	}
	return Scenario{NamedScenario: saved, On: on}, nil
}

// DeleteScenario deletes the saved scenario name, as config.Scenarios.Delete
// does, and removes the faults it added.
func (s *Server) DeleteScenario(name string) error {
	s.resetting.Lock()
	defer s.resetting.Unlock()
	s.scenarioFiles.Lock()
	defer s.scenarioFiles.Unlock()
	if err := s.opts.Scenarios.Delete(name); err != nil {
		return err
	}
	if s.closed {
		return nil
	}
	return s.setScenarioFaults(s.active(), name, nil)
}

// setScenarioFaults replaces the faults that the scenario name added to
// current with specs, each switched on, or leaves current's faults as they
// were if that fails. The caller holds resetting.
func (s *Server) setScenarioFaults(current *epoch, name string, specs []config.Fault) error {
	next := slices.DeleteFunc(slices.Clone(current.faults), func(f plainFault) bool { return f.scenario == name })
	for i, spec := range specs {
		resolved, rule, err := spec.Compile(s.opts.SSH.Users)
		if err != nil {
			return fmt.Errorf("server: scenario %s: faults[%d]: %w", name, i, err)
		}
		next = append(next, newPlainFault(current.newFaultID(resolved.Name), resolved, rule, name))
	}
	if err := s.replaceFaults(current, next); err != nil {
		return fmt.Errorf("server: scenario %s: %w", name, err)
	}
	return nil
}

// isOn reports whether list has any of the faults that the scenario name
// added.
func isOn(list []plainFault, name string) bool {
	return slices.ContainsFunc(list, func(f plainFault) bool { return f.scenario == name })
}
