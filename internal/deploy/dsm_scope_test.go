//go:build linux

package deploy_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kernaxis/xcertm/internal/deploy/dsm"
)

func TestDSMForceRepublishesAndReactivatesWithoutChangingGeneration(t *testing.T) {
	l := newDSM(t)
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g := generation(t, "g1", false)
	deployOK(t, s, "op1", g)
	before, _ := os.Stat(filepath.Join(l.archive, "ABC123/privkey.pem"))
	if r, err := s.Deploy(context.Background(), "op1", g); err != nil || !r.Unchanged || len(l.calls(t)) != 2 {
		t.Fatalf("ordinary retry reactivated services: %+v, %v", r, err)
	}
	if r, err := s.Republish(context.Background(), "forced-op", g); err != nil || !r.Completed || r.Unchanged || r.GenerationID != g.ID() {
		t.Fatalf("forced republication failed: %+v, %v", r, err)
	}
	// Identical files are not rewritten: force reactivates, it does not churn.
	after, _ := os.Stat(filepath.Join(l.archive, "ABC123/privkey.pem"))
	if !os.SameFile(before, after) || count(l.calls(t), "svc1") != 2 || count(l.calls(t), "svc2") != 2 {
		t.Fatal("force did not reactivate every service, or rewrote identical files")
	}
	checkPublished(t, filepath.Join(l.archive, "ABC123"), g, true)
	if r, err := s.Deploy(context.Background(), "forced-op", g); err != nil || !r.Unchanged || len(l.calls(t)) != 4 {
		t.Fatalf("ordinary retry after force was not idempotent: %+v, %v", r, err)
	}
}
