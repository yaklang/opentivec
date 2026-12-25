package memory

// probationStateSize reports the tracked churn counters and recovery tables.
func (s *Store) probationStateSize() (churns, recoveries int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.churns), len(s.recoveries)
}

// ProbationStateSize exposes probationStateSize to external tests.
var ProbationStateSize = (*Store).probationStateSize

// StateSize reports the number of tracked entries per kind of expiring state.
func (s *Store) StateSize() map[string]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return map[string]int{
		"pointers":     len(s.pointers),
		"entities":     len(s.entities),
		"index":        len(s.index),
		"history":      len(s.history),
		"releaseMarks": len(s.releaseMarks),
		"graceKeys":    len(s.graceKeys),
		"edges":        len(s.edges),
		"fingerprints": len(s.fingerprints),
		"networks":     len(s.networks),
		"egressDevs":   len(s.egressDevs),
		"egressBusy":   len(s.egressBusy),
	}
}
