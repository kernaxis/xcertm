//go:build linux

package deploy_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernaxis/xcertm/internal/deploy/dsm"
	"github.com/kernaxis/xcertm/internal/state"
)

// pendingDSM leaves svc1's activation failed so the operation stays pending.
func pendingDSM(t *testing.T) dsmLayout {
	t.Helper()
	l := newDSM(t)
	write(t, filepath.Join(l.scriptDir, "fail-svc1"), nil, 0600)
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, err := s.Deploy(context.Background(), "op1", generation(t, "g1", false))
	if err == nil || r.Completed {
		t.Fatalf("expected a pending operation: %+v, %v", r, err)
	}
	if !strings.Contains(err.Error(), "failed with exit status 9 after ") {
		t.Fatalf("callback failure lacks exit status and duration: %v", err)
	}
	return l
}

func recoverError(t *testing.T, l dsmLayout) error {
	t.Helper()
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.Recover(context.Background())
	if err == nil {
		t.Fatal("recovery unexpectedly succeeded")
	}
	return err
}

func TestDSMAssignmentChangeIsExplained(t *testing.T) {
	for _, tc := range []struct {
		name, services string
		want           []string
	}{
		{"reordered", `{"subscriber":"system","service":"svc2"},{"subscriber":"system","service":"svc1"}`, []string{
			"recorded 2, now 2", "same services, different order", "first difference at position 1: recorded system/svc1, now system/svc2",
		}},
		{"replaced", `{"subscriber":"system","service":"svc1"},{"subscriber":"system","service":"svc3"}`, []string{
			"added: system/svc3", "removed: system/svc2", "first difference at position 2: recorded system/svc2, now system/svc3",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := pendingDSM(t)
			mkdir(t, filepath.Join(l.root, "usr/local/etc/certificate/system/svc3"))
			write(t, filepath.Join(l.archive, "INFO"), []byte(`{"ABC123":{"desc":"keep","services":[`+tc.services+`],"unknown_metadata":{"keep":true}}}`), 0600)
			err := recoverError(t, l)
			var assignment *dsm.AssignmentError
			if !errors.As(err, &assignment) {
				t.Fatalf("expected an assignment error, got %v", err)
			}
			for _, want := range append(tc.want, `DSM certificate entry "ABC123"`, "action: ") {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("message lacks %q:\n%v", want, err)
				}
			}
		})
	}
}

func TestCompletedDriftListsEveryFileAndField(t *testing.T) {
	l := newDSM(t)
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	g := generation(t, "g1", false)
	deployOK(t, s, "op1", g)
	s.Close()

	dir := filepath.Join(l.archive, "ABC123")
	if err := os.Chmod(filepath.Join(dir, "privkey.pem"), 0400); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "cert.pem"), []byte("replaced by another writer"), 0600)

	s, err = dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.Deploy(context.Background(), "op1", g)
	var drift *state.DriftError
	if !errors.As(err, &drift) {
		t.Fatalf("expected a drift error, got %v", err)
	}
	if len(drift.Files) != 2 {
		t.Fatalf("every changed file must be reported, got %d:\n%v", len(drift.Files), err)
	}
	for _, want := range []string{
		filepath.Join(dir, "privkey.pem") + ": mode 0400 (recorded 0600); content identical",
		filepath.Join(dir, "cert.pem") + ": content differs",
		"deploy --force",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("message lacks %q:\n%v", want, err)
		}
	}
}

func TestDescribeChanges(t *testing.T) {
	recorded := state.Snapshot{Exists: true, Hash: strings.Repeat("a", 64), Mode: 0600, UID: 1, GID: 2}
	for _, tc := range []struct {
		name   string
		actual state.Snapshot
		want   string
	}{
		{"missing", state.Snapshot{}, "file is missing (recorded as present)"},
		{"owner", state.Snapshot{Exists: true, Hash: recorded.Hash, Mode: 0600, UID: 0, GID: 0}, "owner uid 0 (recorded 1); group gid 0 (recorded 2); content identical"},
		{"content", state.Snapshot{Exists: true, Hash: strings.Repeat("b", 64), Mode: 0644, UID: 1, GID: 2}, "content differs; mode 0644 (recorded 0600)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := strings.Join(state.DescribeChanges(recorded, tc.actual), "; "); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
