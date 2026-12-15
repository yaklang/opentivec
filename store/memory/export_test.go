package memory

// probationStateSize reports the tracked churn counters and recovery tables.
func (s *Store) probationStateSize() (churns, recoveries int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.churns), len(s.recoveries)
}

// ProbationStateSize exposes probationStateSize to external tests.
var ProbationStateSize = (*Store).probationStateSize
