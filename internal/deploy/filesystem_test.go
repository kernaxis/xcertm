//go:build linux

package deploy_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernaxis/xcertm/internal/deploy/filesystem"
)

func TestFilesystemDeploymentAndRenewedGeneration(t *testing.T) {
	root, dir := privateTempDir(t), t.TempDir()
	write(t, filepath.Join(dir, "unrelated"), []byte("keep"), 0644)
	s, err := filesystem.Open(root, filesystem.Config{DestinationID: "web", Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g1 := generation(t, "g1", false)
	deployOK(t, s, "op1", g1)
	checkPublished(t, dir, g1, true)
	before, _ := os.Stat(filepath.Join(dir, "privkey.pem"))
	deployOK(t, s, "op1", g1)
	after, _ := os.Stat(filepath.Join(dir, "privkey.pem"))
	if !os.SameFile(before, after) {
		t.Fatal("idempotent retry replaced the key")
	}
	g2 := generation(t, "g2", false)
	deployOK(t, s, "op2", g2)
	checkPublished(t, dir, g2, true)
	if string(read(t, filepath.Join(dir, "unrelated"))) != "keep" {
		t.Fatal("unrelated file changed")
	}
	for _, name := range []string{"privkey.pem", "fullchain.pem"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe output permissions")
		}
	}
	r := receipt(t, root, "web")
	if !r.Completed() || r.GenerationID != "g2" || r.Fingerprint == "" || len(r.Files) != 2 {
		t.Fatal("latest receipt missing")
	}
	// Generations are re-rendered from the store on every run: nothing is staged.
	if stages, err := filepath.Glob(filepath.Join(stateDir(root, "web"), "operation-*")); err != nil || len(stages) != 0 {
		t.Fatal("deployment staged a copy of the private key")
	}
}

func TestFilesystemRecoversEveryBoundary(t *testing.T) {
	for _, point := range []string{"prepared", "file-0", "file-1", "published"} {
		t.Run(point, func(t *testing.T) {
			root, dir := privateTempDir(t), t.TempDir()
			config := filesystem.Config{DestinationID: "web", Directory: dir}
			s, err := filesystem.Open(root, config)
			if err != nil {
				t.Fatal(err)
			}
			g := generation(t, "g1", false)
			s.After = func(at string) error {
				if at == point {
					return errors.New("interrupted")
				}
				return nil
			}
			if _, err := s.Deploy(context.Background(), "op1", g); err == nil {
				t.Fatal("boundary not reached")
			}
			s.Close()
			// A new coordinator has neither the generation nor in-memory progress.
			restarted, err := filesystem.Open(root, config)
			if err != nil {
				t.Fatal(err)
			}
			defer restarted.Close()
			r, err := restarted.Deploy(context.Background(), "op1", g)
			if err != nil || !r.Completed || r.OperationID != "op1" {
				t.Fatalf("rerun failed: %v", err)
			}
			checkPublished(t, dir, g, true)
		})
	}
}

// Changes made between an interrupted run and its rerun are judged like any
// other: an unpublished destination still refuses untracked files.
func TestFilesystemChangesBeforeFirstPublication(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		refuse bool
	}{{"content", true}, {"unsafe-key", true}, {"directory", false}, {"receipt", true}} {
		t.Run(tc.kind, func(t *testing.T) {
			root, dir := privateTempDir(t), t.TempDir()
			config := filesystem.Config{DestinationID: "web", Directory: dir}
			s, err := filesystem.Open(root, config)
			if err != nil {
				t.Fatal(err)
			}
			g := generation(t, "g1", false)
			s.After = func(at string) error {
				if at == "file-0" {
					return errors.New("interrupted")
				}
				return nil
			}
			if _, err := s.Deploy(context.Background(), "op1", g); err == nil {
				t.Fatal("expected interruption")
			}
			s.Close()
			switch tc.kind {
			case "content":
				write(t, filepath.Join(dir, "fullchain.pem"), []byte("external"), 0600)
			case "unsafe-key":
				if err := os.Chmod(filepath.Join(dir, "privkey.pem"), 0644); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Rename(dir, dir+"-old"); err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(dir + "-old")
				mkdir(t, dir)
			case "receipt":
				write(t, filepath.Join(stateDir(root, "web"), "receipt.json"), []byte(`{"version":2}`), 0600)
			}
			restarted, err := filesystem.Open(root, config)
			if err == nil {
				defer restarted.Close()
				_, err = restarted.Deploy(context.Background(), "op1", g)
			}
			if !tc.refuse {
				if err != nil {
					t.Fatal(err)
				}
				checkPublished(t, dir, g, true)
				return
			}
			if err == nil {
				t.Fatal("conflict was ignored")
			}
			if _, statErr := os.Stat(filepath.Join(dir, "fullchain.pem")); tc.kind != "content" && !os.IsNotExist(statErr) {
				t.Fatal("certificate written despite the conflict")
			}
		})
	}
}

func TestFilesystemDetectsDriftAndRejectsUntrackedFiles(t *testing.T) {
	root, dir := privateTempDir(t), t.TempDir()
	config := filesystem.Config{DestinationID: "web", Directory: dir}
	write(t, filepath.Join(dir, "fullchain.pem"), []byte("operator file"), 0600)
	s, err := filesystem.Open(root, config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g := generation(t, "g1", false)
	if _, err := s.Deploy(context.Background(), "op1", g); err == nil || !strings.Contains(err.Error(), "untracked") {
		t.Fatal("untracked file was accepted")
	}
	if err := os.Remove(filepath.Join(dir, "fullchain.pem")); err != nil {
		t.Fatal(err)
	}
	deployOK(t, s, "op1", g)
	write(t, filepath.Join(dir, "fullchain.pem"), []byte("operator change"), 0600)
	if _, err := s.Deploy(context.Background(), "op2", generation(t, "g2", false)); err == nil {
		t.Fatal("new generation overwrote drift")
	}
	if string(read(t, filepath.Join(dir, "fullchain.pem"))) != "operator change" {
		t.Fatal("drift was overwritten")
	}
}

func TestFilesystemLocksAndIndependentTargets(t *testing.T) {
	root, a, b := privateTempDir(t), t.TempDir(), t.TempDir()
	config := filesystem.Config{DestinationID: "a", Directory: a}
	first, err := filesystem.Open(root, config)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := filesystem.Open(privateTempDir(t), filesystem.Config{DestinationID: "other", Directory: a}); err == nil {
		other.Close()
		t.Fatal("resource lock bypassed")
	}
	second, err := filesystem.Open(root, filesystem.Config{DestinationID: "b", Directory: b})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	g := generation(t, "g1", false)
	deployOK(t, second, "op-b", g)
	first.After = func(at string) error {
		if at == "file-0" {
			return errors.New("interrupted")
		}
		return nil
	}
	if _, err := first.Deploy(context.Background(), "op-a", g); err == nil {
		t.Fatal("expected interruption")
	}
	first.Close()
	if !receipt(t, root, "b").Completed() || receipt(t, root, "a").Completed() {
		t.Fatal("destinations lost independent results")
	}
	restarted, err := filesystem.Open(root, config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if _, err := restarted.Deploy(context.Background(), "op-a", generation(t, "g1", false)); err == nil || !strings.Contains(err.Error(), "generation ID reused with different material") {
		t.Fatalf("generation ID accepted different key material: %v", err)
	}
	deployOK(t, restarted, "op-a", g)
	checkPublished(t, a, g, true)
	checkPublished(t, b, g, true)
}

func TestFilesystemRejectsRetargetSymlinksAndBadNames(t *testing.T) {
	for _, kind := range []string{"retarget", "symlink", "filename", "same-name"} {
		t.Run(kind, func(t *testing.T) {
			root, dir := privateTempDir(t), t.TempDir()
			config := filesystem.Config{DestinationID: "a", Directory: dir}
			if kind == "filename" {
				config.KeyFile = "../key"
			}
			if kind == "same-name" {
				config.KeyFile = "fullchain.pem"
			}
			if kind == "symlink" {
				if err := os.Symlink(filepath.Join(t.TempDir(), "outside"), filepath.Join(dir, "privkey.pem")); err != nil {
					t.Fatal(err)
				}
			}
			s, err := filesystem.Open(root, config)
			if err == nil {
				if kind == "retarget" {
					s.After = func(at string) error {
						if at == "file-0" {
							return errors.New("interrupted")
						}
						return nil
					}
					_, err = s.Deploy(context.Background(), "op", generation(t, "g1", false))
					s.Close()
					if err == nil {
						t.Fatal("expected interruption before testing destination changes")
					}
					config.Directory = t.TempDir()
					s, err = filesystem.Open(root, config)
				} else {
					_, err = s.Deploy(context.Background(), "op", generation(t, "g1", false))
				}
				if s != nil {
					s.Close()
				}
			}
			if err == nil {
				t.Fatal("unsafe destination accepted")
			}
		})
	}
}

func TestFilesystemCancellation(t *testing.T) {
	root, dir := privateTempDir(t), t.TempDir()
	s, err := filesystem.Open(root, filesystem.Config{DestinationID: "a", Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Deploy(ctx, "op", generation(t, "g1", false)); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	if _, err := os.Stat(filepath.Join(dir, "privkey.pem")); !os.IsNotExist(err) {
		t.Fatal("cancelled run wrote a file")
	}
}

func TestFilesystemForceCanAdoptSafeOutputsButRejectsSymlinksAndUnsafeKeyMode(t *testing.T) {
	for _, kind := range []string{"safe", "symlink", "unsafe-key-mode"} {
		t.Run(kind, func(t *testing.T) {
			root, dir := privateTempDir(t), t.TempDir()
			keyPath := filepath.Join(dir, "privkey.pem")
			if kind == "symlink" {
				if err := os.Symlink(filepath.Join(t.TempDir(), "outside"), keyPath); err != nil {
					t.Fatal(err)
				}
			} else {
				mode := os.FileMode(0600)
				if kind == "unsafe-key-mode" {
					mode = 0644
				}
				write(t, keyPath, []byte("external key"), mode)
			}
			write(t, filepath.Join(dir, "fullchain.pem"), []byte("external certificate"), 0600)
			s, err := filesystem.Open(root, filesystem.Config{DestinationID: "web", Directory: dir})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			g := generation(t, "g1", false)
			r, err := s.Republish(context.Background(), "forced", g)
			if kind == "safe" {
				if err != nil || !r.Completed {
					t.Fatalf("safe adoption failed: %+v, %v", r, err)
				}
				checkPublished(t, dir, g, true)
			} else if err == nil {
				t.Fatal("force bypassed path or key-metadata safety")
			}
		})
	}
}

func TestFilesystemCrashReleasesLocks(t *testing.T) {
	root, dir := privateTempDir(t), t.TempDir()
	config := filesystem.Config{DestinationID: "crash", Directory: dir}
	s, err := filesystem.Open(root, config)
	if err != nil {
		t.Fatal(err)
	}
	g := generation(t, "g1", false)
	s.After = func(at string) error {
		if at == "prepared" {
			return errors.New("interrupted")
		}
		return nil
	}
	if _, err := s.Deploy(context.Background(), "op", g); err == nil {
		t.Fatal("expected interruption")
	}
	s.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestFilesystemCrashHelper$")
	cmd.Env = append(os.Environ(), "XCERTM_CRASH_STATE="+root, "XCERTM_CRASH_TARGET="+dir)
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 77 {
		t.Fatalf("child did not reach crash boundary: %v", err)
	}
	restarted, err := filesystem.Open(root, config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if _, err := restarted.Deploy(context.Background(), "op", g); err != nil {
		t.Fatal(err)
	}
	checkPublished(t, dir, g, true)
}

func TestFilesystemCrashHelper(t *testing.T) {
	root := os.Getenv("XCERTM_CRASH_STATE")
	if root == "" {
		return
	}
	s, err := filesystem.Open(root, filesystem.Config{DestinationID: "crash", Directory: os.Getenv("XCERTM_CRASH_TARGET")})
	if err != nil {
		t.Fatal(err)
	}
	s.After = func(at string) error {
		if at == "file-0" {
			os.Exit(77)
		}
		return nil
	}
	// Another generation, as after an issuance that raced the crash.
	_, err = s.Deploy(context.Background(), "child-op", generation(t, "child", false))
	t.Fatalf("crash boundary not reached: %v", err)
}
