//go:build linux

package deploy_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernaxis/xcertm/internal/deploy/dsm"
	"github.com/kernaxis/xcertm/internal/deploy/filesystem"
	"github.com/kernaxis/xcertm/internal/state"
)

func progressLog(l *dsmLayout) *strings.Builder {
	var log strings.Builder
	l.config.Progress = func(message string) { log.WriteString(message + "\n") }
	return &log
}

// Field regression (v0.1.4): DSM reordered the services of an entry while
// one callback was failing, which blocked every later run.
func TestDSMReorderedServicesConverge(t *testing.T) {
	l := threeDSMServices(t)
	write(t, filepath.Join(l.scriptDir, "fail-svc2"), nil, 0600)
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	g := generation(t, "g1", false)
	if r, err := s.Deploy(context.Background(), "op1", g); err == nil || r.Completed {
		t.Fatalf("expected svc2 to fail: %+v, %v", r, err)
	}
	s.Close()
	write(t, filepath.Join(l.archive, "INFO"), []byte(`{"ABC123":{"services":[{"subscriber":"system","service":"svc3"},{"subscriber":"system","service":"svc2"},{"subscriber":"system","service":"svc1"}]}}`), 0600)
	if err := os.Remove(filepath.Join(l.scriptDir, "fail-svc2")); err != nil {
		t.Fatal(err)
	}
	s, err = dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, err := s.Deploy(context.Background(), "op1", g)
	if err != nil || !r.Completed {
		t.Fatalf("reordered services blocked convergence: %+v, %v", r, err)
	}
	calls := l.calls(t)
	if count(calls, "svc1") != 1 || count(calls, "svc2") != 2 || count(calls, "svc3") != 1 {
		t.Fatalf("only the failed service should be reactivated: %v", calls)
	}
	if r.Services[0].Name != "system/svc3" {
		t.Fatalf("services should follow DSM's current order: %+v", r.Services)
	}
}

// Field regression (v0.1.4): DSM set the archive files to 0400 without
// changing their content, and every later run refused to start.
func TestDSMModeChangedByDSMIsAccepted(t *testing.T) {
	l := newDSM(t)
	log := progressLog(&l)
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	g := generation(t, "g1", false)
	deployOK(t, s, "op1", g)
	s.Close()
	dir := filepath.Join(l.archive, "ABC123")
	for _, name := range []string{"privkey.pem", "cert.pem", "chain.pem", "fullchain.pem"} {
		if err := os.Chmod(filepath.Join(dir, name), 0400); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := os.Stat(filepath.Join(dir, "privkey.pem"))
	s, err = dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if r, err := s.Deploy(context.Background(), "op1", g); err != nil || !r.Unchanged {
		t.Fatalf("mode change by DSM was not accepted silently: %+v, %v", r, err)
	}
	g2 := generation(t, "g2", false)
	deployOK(t, s, "op2", g2)
	after, err := os.Stat(filepath.Join(dir, "privkey.pem"))
	if err != nil || after.Mode().Perm() != 0400 || os.SameFile(before, after) {
		t.Fatal("renewal did not rewrite the key while keeping DSM's mode")
	}
	checkPublished(t, dir, g2, true)
	if strings.Contains(log.String(), "warning") {
		t.Fatalf("a mode change alone must not warn:\n%s", log)
	}
}

func TestDSMContentChangedByThirdPartyIsOverwrittenWithWarning(t *testing.T) {
	l := newDSM(t)
	log := progressLog(&l)
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g := generation(t, "g1", false)
	deployOK(t, s, "op1", g)
	path := filepath.Join(l.dirs()[1], "cert.pem")
	write(t, path, []byte("replaced by another writer"), 0644)
	r, err := s.Deploy(context.Background(), "op1", g)
	if err != nil || !r.Completed || r.Unchanged {
		t.Fatalf("third-party change was not repaired: %+v, %v", r, err)
	}
	checkPublished(t, l.dirs()[1], g, false)
	if info, _ := os.Stat(path); info.Mode().Perm() != 0644 {
		t.Fatal("existing mode was not preserved")
	}
	if !strings.Contains(log.String(), "warning: deployment files changed since xcertm last published them; overwriting them\n  "+path+": content differs") {
		t.Fatalf("overwrite was not reported:\n%s", log)
	}
	if count(l.calls(t), "svc1") != 2 || count(l.calls(t), "svc2") != 1 {
		t.Fatal("only the service whose file was rewritten should be reactivated", l.calls(t))
	}
}

func TestDSMServiceAddedAndRemoved(t *testing.T) {
	l := newDSM(t)
	log := progressLog(&l)
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g := generation(t, "g1", false)
	deployOK(t, s, "op1", g)
	mkdir(t, filepath.Join(l.root, "usr/local/etc/certificate/system/svc3"))
	write(t, filepath.Join(l.archive, "INFO"), []byte(`{"ABC123":{"services":[{"subscriber":"system","service":"svc1"},{"subscriber":"system","service":"svc3"}]}}`), 0600)
	r, err := s.Deploy(context.Background(), "op1", g)
	if err != nil || !r.Completed || len(r.Services) != 2 {
		t.Fatalf("assignment change not handled: %+v, %v", r, err)
	}
	if calls := l.calls(t); count(calls, "svc1") != 1 || count(calls, "svc2") != 1 || count(calls, "svc3") != 1 {
		t.Fatalf("only the new service should be activated: %v", calls)
	}
	checkPublished(t, filepath.Join(l.root, "usr/local/etc/certificate/system/svc3"), g, true)
	for _, want := range []string{"services added since the last deployment: system/svc3", "services no longer assigned, left untouched: system/svc2"} {
		if !strings.Contains(log.String(), want) {
			t.Fatalf("missing %q in:\n%s", want, log)
		}
	}
}

// The journal of the earlier model is retired, never replayed, and every
// service is reactivated once on the first convergent run.
func TestLegacyJournalIsRetiredAndRepublished(t *testing.T) {
	l := newDSM(t)
	log := progressLog(&l)
	writeLegacyJournal(t, l.state, "nas")
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g := generation(t, "g1", false)
	deployOK(t, s, "op1", g)
	dir := stateDir(l.state, "nas")
	if _, err := os.Stat(filepath.Join(dir, "current.json")); !os.IsNotExist(err) {
		t.Fatal("legacy journal still active")
	}
	if string(read(t, filepath.Join(dir, "legacy-journal.json"))) != `{"version":3,"stage":"operation-legacy"}` {
		t.Fatal("legacy journal not kept for diagnosis")
	}
	if count(l.calls(t), "svc1") != 1 || count(l.calls(t), "svc2") != 1 {
		t.Fatal("services not reactivated once", l.calls(t))
	}
	if !strings.Contains(log.String(), "retired deployment journal of an earlier xcertm version") {
		t.Fatalf("retirement not reported:\n%s", log)
	}
	writeLegacyJournal(t, l.state, "nas")
	deployOK(t, s, "op1", g)
	if _, err := os.Stat(filepath.Join(dir, "legacy-journal-1.json")); err != nil {
		t.Fatal("a second retired journal overwrote the first")
	}
}

func TestLegacyOwnershipEntryIsReleased(t *testing.T) {
	for _, tc := range []struct {
		name  string
		other bool
	}{{"only-this-destination", false}, {"shared-with-another", true}} {
		t.Run(tc.name, func(t *testing.T) {
			l := newDSM(t)
			store := stateDir(l.state, "nas")
			owners := []map[string]any{{"store": store, "operation_id": "old", "paths": []string{filepath.Join(l.archive, "ABC123/cert.pem")}}}
			if tc.other {
				owners = append(owners, map[string]any{"store": "/elsewhere/deployments/other", "operation_id": "other", "paths": []string{"/elsewhere/cert.pem"}})
			}
			data, err := json.Marshal(map[string]any{"version": 1, "owners": owners})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(l.archive, ".xcertm-pending")
			write(t, path, data, 0600)
			writeLegacyJournal(t, l.state, "nas")
			s, err := dsm.Open(l.state, l.config)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			deployOK(t, s, "op1", generation(t, "g1", false))
			remaining, err := os.ReadFile(path)
			if !tc.other {
				if !os.IsNotExist(err) {
					t.Fatal("empty legacy registry not removed")
				}
				return
			}
			if err != nil || strings.Contains(string(remaining), store) || !strings.Contains(string(remaining), "/elsewhere/deployments/other") {
				t.Fatalf("legacy registry not narrowed to other destinations: %s, %v", remaining, err)
			}
		})
	}
}

func TestFilesystemDriftPolicy(t *testing.T) {
	root, dir := privateTempDir(t), t.TempDir()
	config := filesystem.Config{DestinationID: "web", Directory: dir}
	s, err := filesystem.Open(root, config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g1 := generation(t, "g1", false)
	deployOK(t, s, "op1", g1)
	key := filepath.Join(dir, "privkey.pem")

	// Mode and owner are the operator's, as long as the key stays private.
	if err := os.Chmod(key, 0400); err != nil {
		t.Fatal(err)
	}
	g2 := generation(t, "g2", false)
	deployOK(t, s, "op2", g2)
	if info, _ := os.Stat(key); info.Mode().Perm() != 0400 {
		t.Fatal("operator mode not preserved")
	}
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	_, err = s.Deploy(context.Background(), "op3", generation(t, "g3", false))
	if err == nil || !strings.Contains(err.Error(), "unsafe private key permissions") {
		t.Fatalf("unsafe key mode accepted: %v", err)
	}
	if _, err := s.Republish(context.Background(), "forced", g2); err == nil {
		t.Fatal("force bypassed unsafe key permissions")
	}
	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}

	// Content changed by someone else is refused unless forced.
	chain := filepath.Join(dir, "fullchain.pem")
	write(t, chain, []byte("operator change"), 0600)
	g3 := generation(t, "g3", false)
	_, err = s.Deploy(context.Background(), "op3", g3)
	var drift *state.DriftError
	if !errors.As(err, &drift) || len(drift.Files) != 1 || !strings.Contains(err.Error(), chain+": content differs from the version xcertm last published") || !strings.Contains(err.Error(), "deploy --force") {
		t.Fatalf("drift not refused with an explanation: %v", err)
	}
	if string(read(t, chain)) != "operator change" {
		t.Fatal("refused run wrote a file")
	}
	if r, err := s.Republish(context.Background(), "forced", g3); err != nil || !r.Completed {
		t.Fatalf("force did not overwrite drift: %+v, %v", r, err)
	}
	checkPublished(t, dir, g3, true)
}

// A crash between two writes must not later look like a third-party change,
// even if the next run publishes another generation.
func TestFilesystemInterruptedPublicationIsNotDrift(t *testing.T) {
	root, dir := privateTempDir(t), t.TempDir()
	config := filesystem.Config{DestinationID: "web", Directory: dir}
	s, err := filesystem.Open(root, config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	deployOK(t, s, "op1", generation(t, "g1", false))
	s.After = func(at string) error {
		if at == "file-0" {
			return errors.New("interrupted")
		}
		return nil
	}
	if _, err := s.Deploy(context.Background(), "op2", generation(t, "g2", false)); err == nil {
		t.Fatal("boundary not reached")
	}
	s.After = nil
	g3 := generation(t, "g3", false)
	deployOK(t, s, "op3", g3)
	checkPublished(t, dir, g3, true)
}

// Two interrupted publications in a row: content written by the first must
// still be recognized after the second replaces the pending digests.
func TestFilesystemSuccessiveInterruptionsAreNotDrift(t *testing.T) {
	root, dir := privateTempDir(t), t.TempDir()
	s, err := filesystem.Open(root, filesystem.Config{DestinationID: "web", Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	deployOK(t, s, "op-a", generation(t, "a", false))
	interrupt := func(op, id, point string) {
		t.Helper()
		s.After = func(at string) error {
			if at == point {
				return errors.New("interrupted")
			}
			return nil
		}
		if _, err := s.Deploy(context.Background(), op, generation(t, id, false)); err == nil || err.Error() != "interrupted" {
			t.Fatalf("boundary %s not reached: %v", point, err)
		}
		s.After = nil
	}
	interrupt("op-b", "b", "file-1")
	gc := generation(t, "c", false)
	s.After = func(at string) error {
		if at == "file-0" {
			return errors.New("interrupted")
		}
		return nil
	}
	if _, err := s.Deploy(context.Background(), "op-c", gc); err == nil || err.Error() != "interrupted" {
		t.Fatalf("boundary not reached: %v", err)
	}
	s.After = nil
	deployOK(t, s, "op-c", gc)
	checkPublished(t, dir, gc, true)
}
