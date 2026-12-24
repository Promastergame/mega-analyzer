package dataflow

// An incomplete array identity/cycle is not a reusable proof of absence.
// Reuse the normal cycle-cut invalidation for every enclosing scalar query.
func (s *sliceState) incompleteTraceDependency() { s.cycleCuts++ }

func (s *sliceState) parameterBelongsToCall(owner string, call invokeCall) bool {
	for _, signature := range s.resolveCallees(call) {
		if signature == owner {
			return true
		}
	}
	return false
}
