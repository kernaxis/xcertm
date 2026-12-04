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
)

func threeDSMServices(t *testing.T) dsmLayout {
	t.Helper()
	l := newDSM(t)
	mkdir(t, filepath.Join(l.root, "usr/local/etc/certificate/system/svc3"))
	write(t, filepath.Join(l.archive, "INFO"), []byte(`{"ABC123":{"services":[{"subscriber":"system","service":"svc1"},{"subscriber":"system","service":"svc2"},{"subscriber":"system","service":"svc3"}]}}`), 0600)
	return l
}

func TestDSMActivationFailuresDoNotBlockOtherServices(t *testing.T) {
	l := threeDSMServices(t)
	for _, name := range []string{"svc1", "svc2"} {
		write(t, filepath.Join(l.scriptDir, "fail-"+name), nil, 0600)
	}
	s, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	g := generation(t, "g1", false)
	r, err := s.Deploy(context.Background(), "op1", g)
	if err == nil || r.Completed || !strings.Contains(err.Error(), "system/svc1") || !strings.Contains(err.Error(), "system/svc2") {
		t.Fatalf("service failures not reported: %+v, %v", r, err)
	}
	s.Close()
	recorded := receipt(t, l.state, "nas")
	if !recorded.Published || len(recorded.Services) != 3 || recorded.Services[0].Activation != "callback-failed" || recorded.Services[1].Activation != "callback-failed" || recorded.Services[2].Activation != "callback-succeeded" {
		t.Fatalf("independent service results not checkpointed: %+v", recorded.Services)
	}
	if !strings.Contains(recorded.Services[0].Error, "exit status 9") {
		t.Fatalf("failure cause not recorded: %q", recorded.Services[0].Error)
	}
	if len(r.Services) != 3 || !r.Services[0].FilesPublished || r.Services[0].Activation != "callback-failed" || r.Services[0].Error == "" || r.Services[2].Activation != "callback-succeeded" {
		t.Fatal("partial service outcomes not returned", r.Services)
	}
	for _, dir := range append(l.dirs(), filepath.Join(l.root, "usr/local/etc/certificate/system/svc3")) {
		checkPublished(t, dir, g, true)
	}
	for _, name := range []string{"svc1", "svc2", "svc3"} {
		if count(l.calls(t), name) != 1 {
			t.Fatal("an independent service was not attempted", l.calls(t))
		}
	}
	for _, name := range []string{"svc1", "svc2"} {
		if err := os.Remove(filepath.Join(l.scriptDir, "fail-"+name)); err != nil {
			t.Fatal(err)
		}
	}
	restarted, err := dsm.Open(l.state, l.config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	r, err = restarted.Deploy(context.Background(), "op1", g)
	if err != nil || !r.Completed || r.GenerationID != "g1" || r.Services[0].Error != "" {
		t.Fatalf("rerun did not converge: %+v, %v", r, err)
	}
	if count(l.calls(t), "svc1") != 2 || count(l.calls(t), "svc2") != 2 || count(l.calls(t), "svc3") != 1 {
		t.Fatal("rerun repeated a service that had succeeded", l.calls(t))
	}
}

// A service is never activated on files xcertm did not publish, and only that
// service is affected. Cancellation stops every remaining callback.
func TestDSMStopsOnIntegrityConflictAndCancellation(t *testing.T) {
	svc3 := func(l dsmLayout) string {
		return filepath.Join(l.root, "usr/local/etc/certificate/system/svc3/cert.pem")
	}
	for _, kind := range []string{"callback-changed-file", "published-file-changed", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			l := threeDSMServices(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "callback-changed-file" {
				// The test fixture path is passed through an environment-free file
				// locator beside the fake script, never supplied as shell code.
				write(t, filepath.Join(l.scriptDir, "target"), []byte(svc3(l)), 0600)
				write(t, filepath.Join(l.scriptDir, "system"), []byte("#!/bin/sh\necho \"$1\" >> \"${0%/*}/calls\"\nfile=$(cat \"${0%/*}/target\")\nprintf changed > \"$file\"\nexit 1\n"), 0700)
			}
			s, err := dsm.Open(l.state, l.config)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			s.After = func(point string) error {
				if point != "published" {
					return nil
				}
				switch kind {
				case "cancelled":
					cancel()
				case "published-file-changed":
					return os.WriteFile(svc3(l), []byte("external change"), 0600)
				}
				return nil
			}
			_, err = s.Deploy(ctx, "op", generation(t, "g1", false))
			if err == nil {
				t.Fatal("global failure was masked")
			}
			calls := l.calls(t)
			if count(calls, "svc3") != 0 {
				t.Fatal("a service was activated on changed files", calls)
			}
			switch kind {
			case "cancelled":
				if !errors.Is(err, context.Canceled) || len(calls) != 0 {
					t.Fatal("callbacks continued after cancellation", calls)
				}
			default:
				if !strings.Contains(err.Error(), svc3(l)) || !strings.Contains(err.Error(), "activation stopped") {
					t.Fatalf("integrity failure does not name the file: %v", err)
				}
			}
		})
	}
}
