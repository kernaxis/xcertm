package dsm

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kernaxis/xcertm/internal/state"
)

// AssignmentError reports why a pending operation's service groups no longer
// match the services DSM assigns to its certificate entry. Recovery currently
// compares them by position, so a reordering alone is enough to stop it.
type AssignmentError struct {
	Entry    string
	Recorded []string
	Current  []string
}

func (e *AssignmentError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "services assigned to DSM certificate entry %q changed since the pending operation was prepared (recorded %d, now %d)", e.Entry, len(e.Recorded), len(e.Current))
	added, removed := difference(e.Current, e.Recorded), difference(e.Recorded, e.Current)
	if len(added) > 0 {
		fmt.Fprintf(&b, "\n  added: %s", strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		fmt.Fprintf(&b, "\n  removed: %s", strings.Join(removed, ", "))
	}
	if len(added) == 0 && len(removed) == 0 {
		b.WriteString("\n  same services, different order")
	}
	for i := 0; i < min(len(e.Recorded), len(e.Current)); i++ {
		if e.Recorded[i] != e.Current[i] {
			fmt.Fprintf(&b, "\n  first difference at position %d: recorded %s, now %s", i+1, e.Recorded[i], e.Current[i])
			break
		}
	}
	b.WriteString("\n  action: a pending operation cannot be forced past an assignment change; restore the recorded assignments (order included) in DSM, then rerun")
	return b.String()
}

// difference returns the entries of a absent from b, preserving a's order.
func difference(a, b []string) []string {
	var out []string
	for _, value := range a {
		if !slices.Contains(b, value) {
			out = append(out, value)
		}
	}
	return out
}

func checkAssignments(j *state.Journal, entry certInfo) error {
	recorded := make([]string, 0, len(j.Groups))
	for _, group := range j.Groups[1:] {
		recorded = append(recorded, group.Name)
	}
	current := make([]string, 0, len(entry.Services))
	for _, s := range entry.Services {
		current = append(current, serviceKey(s))
	}
	if !slices.Equal(recorded, current) {
		return &AssignmentError{Entry: j.Target, Recorded: recorded, Current: current}
	}
	return nil
}
