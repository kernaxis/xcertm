package state

import (
	"fmt"
	"strings"
)

// FileDrift describes how one deployment file differs from its recorded state.
// Contents are compared by digest, but digests are not reported: they would
// add nothing actionable and one of them is derived from a private key.
type FileDrift struct {
	Path    string
	Changes []string
}

// DriftError reports every file that differs from the recorded state, rather
// than only the first, so an operator can see the full extent of a change.
type DriftError struct {
	Summary string
	Files   []FileDrift
	Hint    string
}

func (e *DriftError) Error() string {
	var b strings.Builder
	b.WriteString(e.Summary)
	for _, file := range e.Files {
		fmt.Fprintf(&b, "\n  %s: %s", file.Path, strings.Join(file.Changes, "; "))
	}
	if e.Hint != "" {
		b.WriteString("\n  action: " + e.Hint)
	}
	return b.String()
}

// DescribeChanges lists the observed differences from a recorded snapshot.
func DescribeChanges(recorded, actual Snapshot) []string {
	switch {
	case recorded.Exists && !actual.Exists:
		return []string{"file is missing (recorded as present)"}
	case !recorded.Exists && actual.Exists:
		return []string{"file is present (recorded as absent)"}
	case !recorded.Exists:
		return nil
	}
	var changes []string
	if actual.Hash != recorded.Hash {
		changes = append(changes, "content differs")
	}
	if actual.Mode != recorded.Mode {
		changes = append(changes, fmt.Sprintf("mode %04o (recorded %04o)", actual.Mode, recorded.Mode))
	}
	if actual.UID != recorded.UID {
		changes = append(changes, fmt.Sprintf("owner uid %d (recorded %d)", actual.UID, recorded.UID))
	}
	if actual.GID != recorded.GID {
		changes = append(changes, fmt.Sprintf("group gid %d (recorded %d)", actual.GID, recorded.GID))
	}
	if len(changes) > 0 && actual.Hash == recorded.Hash {
		changes = append(changes, "content identical")
	}
	return changes
}

func describeDirectory(recorded, actual Directory) []string {
	if actual.Device != recorded.Device || actual.Inode != recorded.Inode {
		return []string{"directory was replaced (different device or inode)"}
	}
	var changes []string
	if actual.Mode != recorded.Mode {
		changes = append(changes, fmt.Sprintf("mode %04o (recorded %04o)", actual.Mode, recorded.Mode))
	}
	if actual.UID != recorded.UID {
		changes = append(changes, fmt.Sprintf("owner uid %d (recorded %d)", actual.UID, recorded.UID))
	}
	if actual.GID != recorded.GID {
		changes = append(changes, fmt.Sprintf("group gid %d (recorded %d)", actual.GID, recorded.GID))
	}
	return changes
}

// Hints describe what the current recovery model actually permits.
const (
	hintCompletedDrift = "if this change is expected, `xcertm deploy --force` republishes the stored generation; otherwise identify the other writer first (DSM, another tool or another destination sharing these files)"
	hintPendingDrift   = "a pending operation cannot be forced past an external change; stop the other writer and restore the recorded contents and metadata, then rerun"
	hintGuardDrift     = "a pending operation cannot be forced past a configuration change; restore the recorded configuration, then rerun"
)
