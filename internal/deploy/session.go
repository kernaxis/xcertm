package deploy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kernaxis/xcertm/internal/domain"
	"github.com/kernaxis/xcertm/internal/state"
)

// Binding separates a stable destination identity from concrete access/layout.
type Binding struct {
	DestinationID, Kind, Resource, Configuration, LockName string
}

type Plan struct {
	Target  string
	Batches []state.Batch
	// AllowExisting adopts existing files at paths no receipt records.
	AllowExisting bool
	// OverwriteChanged rewrites files changed by a third party since the last
	// publication, with a warning, instead of refusing. DSM rewrites its own
	// certificate files, so only its adapter sets it.
	OverwriteChanged bool
}

// Target is consumed by the shared coordinator and implemented by both local
// adapters. Planning is read-only and reflects the destination as it is now.
type Target interface {
	Binding() Binding
	Plan(domain.Generation) (Plan, error)
}

// Activator is required only for plans that activate services (DSM).
type Activator interface {
	Activate(context.Context, string) error
}

// Initializer is used by DSM to reserve/register an automatically managed
// entry before read-only planning. It owns durable metadata recovery; Session
// holds both locks and supplies the same fault boundaries as file deployment.
type Initializer interface {
	Initialize(context.Context, string, domain.Generation, func(string) error) error
}

// StateDirectory locates coordinator and adapter state for one destination.
func StateDirectory(root, destinationID string) string {
	return filepath.Join(root, "deployments", state.Digest([]byte(destinationID)))
}

type Result struct {
	OperationID, DestinationID, CertificateID, GenerationID string
	Completed                                               bool
	Services                                                []ServiceResult `json:"services,omitempty"`
	Unchanged                                               bool            `json:"unchanged,omitempty"`
}

// ServiceResult reports file publication and callback execution, not live
// process health or the certificate currently served by an application.
type ServiceResult struct {
	Name           string `json:"name"`
	FilesPublished bool   `json:"files_published"`
	Activation     string `json:"activation"`
	// Error describes the last failed activation: exit status, signal or
	// timeout and duration, never the callback's output.
	Error string `json:"error,omitempty"`
}

// Session holds resource and destination locks until Close. Its methods must
// not be called concurrently.
type Session struct {
	// After optionally injects a failure after a durable boundary. Normal
	// callers leave it nil; recovery tests use it to simulate process loss.
	After func(string) error
	// Progress optionally receives warnings and notable decisions.
	Progress func(string)
	target   Target
	binding  Binding
	receipts state.ReceiptStore
	locks    []*os.File
	closed   bool
}

func Open(stateRoot string, target Target) (*Session, error) {
	b := target.Binding()
	if strings.TrimSpace(b.DestinationID) == "" || b.Kind == "" || b.Configuration == "" || b.LockName == "" || filepath.Base(b.LockName) != b.LockName {
		return nil, errors.New("incomplete deployment binding")
	}
	resource, err := filepath.Abs(b.Resource)
	if err != nil {
		return nil, err
	}
	b.Resource = resource
	if _, err := state.InspectDirectory(resource); err != nil {
		return nil, err
	}
	root, err := filepath.Abs(stateRoot)
	if err != nil {
		return nil, err
	}
	if err := state.PrivateDir(root); err != nil {
		return nil, err
	}
	parent := filepath.Join(root, "deployments")
	if err := state.PrivateDir(parent); err != nil {
		return nil, err
	}
	dir := StateDirectory(root, b.DestinationID)
	if err := state.PrivateDir(dir); err != nil {
		return nil, err
	}
	s := &Session{target: target, binding: b, receipts: state.ReceiptStore{Dir: dir}}
	for _, path := range []string{filepath.Join(resource, b.LockName), filepath.Join(dir, ".lock")} {
		lock, err := state.Lock(path)
		if err != nil {
			s.Close()
			return nil, err
		}
		s.locks = append(s.locks, lock)
	}
	r, err := s.receipts.Load()
	if err == nil && r != nil {
		err = s.checkBinding(r)
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Session) Close() error {
	var err error
	for i := len(s.locks) - 1; i >= 0; i-- {
		err = errors.Join(err, s.locks[i].Close())
	}
	s.locks = nil
	s.closed = true
	return err
}

func (s *Session) report(format string, args ...any) {
	if s.Progress != nil {
		s.Progress(fmt.Sprintf(format, args...))
	}
}

func (s *Session) boundary(ctx context.Context, point string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.After != nil {
		return s.After(point)
	}
	return nil
}

func (s *Session) checkBinding(r *state.Receipt) error {
	b := s.binding
	if r.DestinationID != b.DestinationID || r.Kind != b.Kind || r.Resource != b.Resource || r.Configuration != b.Configuration {
		return errors.New("destination configuration differs from recorded deployment; use its original binding")
	}
	return nil
}

func result(r *state.Receipt) Result {
	if r == nil {
		return Result{}
	}
	out := Result{OperationID: r.OperationID, DestinationID: r.DestinationID, CertificateID: r.CertificateID, GenerationID: r.GenerationID, Completed: r.Completed()}
	for _, service := range r.Services {
		out.Services = append(out.Services, ServiceResult{Name: service.Name, FilesPublished: r.Published, Activation: service.Activation, Error: service.Error})
	}
	return out
}

// Inspect reads recorded outcomes without taking deployment locks, creating a
// missing store, or probing/reloading live services.
func Inspect(stateRoot, destinationID string) (Result, error) {
	r, err := state.ReceiptStore{Dir: StateDirectory(stateRoot, destinationID)}.Load()
	if err != nil || r == nil {
		return Result{}, err
	}
	if r.DestinationID != destinationID {
		return Result{}, errors.New("deployment receipt has a different destination identity")
	}
	return result(r), nil
}

// Deploy brings the destination to the generation. Rerunning it after any
// interruption converges: unchanged files are not rewritten and only services
// whose files changed or whose activation has not succeeded are reactivated.
func (s *Session) Deploy(ctx context.Context, operationID string, generation domain.Generation) (Result, error) {
	return s.deploy(ctx, operationID, generation, false)
}

// Republish is Deploy with --force: files changed by a third party or present
// before the first publication are overwritten, and every service is
// reactivated. Unsafe private key permissions are still refused.
func (s *Session) Republish(ctx context.Context, operationID string, generation domain.Generation) (Result, error) {
	return s.deploy(ctx, operationID, generation, true)
}

// file is one planned file with what preflight observed and decided for it.
type file struct {
	state.Content
	index  int
	hash   string
	before state.Snapshot
	write  bool
}

func (s *Session) deploy(ctx context.Context, operationID string, generation domain.Generation, force bool) (Result, error) {
	if s.closed {
		return Result{}, errors.New("deployment session is closed")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(operationID) == "" {
		return Result{}, errors.New("operation ID is required")
	}
	material, err := Render(generation)
	if err != nil {
		return Result{}, err
	}
	previous, err := s.receipts.Load()
	if err != nil {
		return Result{}, err
	}
	if previous != nil {
		if err := s.checkBinding(previous); err != nil {
			return result(previous), err
		}
		if previous.CertificateID != generation.CertificateID() {
			return result(previous), errors.New("destination already belongs to another managed certificate")
		}
		if previous.GenerationID == generation.ID() && previous.Fingerprint != material.Fingerprint {
			return result(previous), errors.New("generation ID reused with different material")
		}
		if previous.OperationID == operationID && previous.GenerationID != generation.ID() {
			return result(previous), errors.New("operation ID reused with different generation material")
		}
	}
	legacy, err := s.receipts.HasLegacyJournal()
	if err != nil {
		return result(previous), err
	}
	if err := s.retireLegacyState(); err != nil {
		return result(previous), err
	}
	if initializer, ok := s.target.(Initializer); ok {
		if err := initializer.Initialize(ctx, operationID, generation, func(point string) error { return s.boundary(ctx, point) }); err != nil {
			return result(previous), err
		}
	}
	plan, err := s.target.Plan(generation)
	if err != nil {
		return result(previous), err
	}
	if previous != nil && previous.Target != plan.Target {
		s.report("publishing to %s instead of %s recorded by the last deployment", plan.Target, previous.Target)
	}
	if err := s.boundary(ctx, "prepared"); err != nil {
		return result(previous), err
	}
	files, err := s.preflight(previous, legacy, plan, force)
	if err != nil {
		return result(previous), err
	}

	next := &state.Receipt{
		OperationID:   operationID,
		DestinationID: s.binding.DestinationID,
		CertificateID: generation.CertificateID(),
		GenerationID:  generation.ID(),
		Fingerprint:   material.Fingerprint,
		Kind:          s.binding.Kind,
		Resource:      s.binding.Resource,
		Configuration: s.binding.Configuration,
		Target:        plan.Target,
		Files:         map[string]string{},
	}
	written := false
	for _, batch := range files {
		for _, f := range batch {
			written = written || f.write
		}
	}
	// Decide activations before writing, so that a crash after the writes
	// still leaves the affected services pending in the receipt.
	for i, batch := range plan.Batches {
		if batch.Reload == "" {
			continue
		}
		record, known := state.ServiceRecord{}, false
		if previous != nil {
			record, known = previous.Service(batch.Reload)
		}
		changed := slices.ContainsFunc(files[i], func(f file) bool { return f.write })
		if force || !known || changed || !record.Settled() || previous.GenerationID != generation.ID() || !previous.Published {
			record = state.ServiceRecord{Name: batch.Reload, Activation: state.ActivationPending}
		}
		next.Services = append(next.Services, record)
	}
	s.reportAssignments(previous, next)

	if written {
		// Record what is about to be written before the first write.
		checkpoint := *next
		checkpoint.Files, checkpoint.Pending = map[string]string{}, map[string]string{}
		if previous != nil {
			for path, hash := range previous.Files {
				checkpoint.Files[path] = hash
			}
			for path, hash := range previous.Pending {
				checkpoint.Pending[path] = hash
			}
		}
		for _, batch := range files {
			for _, f := range batch {
				if !f.write {
					continue
				}
				// Preflight accepted the current content: record it, so that a
				// pending digest replaced below is not later taken for drift.
				if f.before.Exists {
					checkpoint.Files[f.Path] = f.before.Hash
				}
				if !f.Remove {
					checkpoint.Pending[f.Path] = f.hash
				}
			}
		}
		if err := s.receipts.Save(&checkpoint); err != nil {
			return result(previous), err
		}
		for _, batch := range files {
			for _, f := range batch {
				if !f.write {
					continue
				}
				if err := s.write(f); err != nil {
					return result(&checkpoint), err
				}
				if err := s.boundary(ctx, fmt.Sprintf("file-%d", f.index)); err != nil {
					return result(&checkpoint), err
				}
			}
		}
	}
	for _, batch := range files {
		for _, f := range batch {
			if !f.Remove {
				next.Files[f.Path] = f.hash
			}
		}
	}
	next.Published = true
	if err := s.receipts.Save(next); err != nil {
		return result(previous), err
	}
	if err := s.boundary(ctx, "published"); err != nil {
		return result(next), err
	}
	activated, err := s.activate(ctx, next, plan, files)
	out := result(next)
	out.Unchanged = err == nil && !written && !activated
	return out, err
}

// preflight inspects every planned file before the first write and returns
// them grouped like the plan's batches. Nothing is written when it fails.
func (s *Session) preflight(previous *state.Receipt, legacy bool, plan Plan, force bool) ([][]file, error) {
	changed := &state.DriftError{Summary: "deployment files changed since xcertm last published them"}
	var untracked []string
	out := make([][]file, len(plan.Batches))
	index := 0
	for i, batch := range plan.Batches {
		for _, content := range batch.Files {
			now, err := state.Inspect(content.Path)
			if err != nil {
				return nil, err
			}
			if content.Private && now.Exists && now.Mode&0137 != 0 {
				return nil, fmt.Errorf("unsafe private key permissions: %s has mode %04o (owner execute, group write or execute, and any access by others are refused); fix them, then rerun", content.Path, now.Mode)
			}
			f := file{Content: content, index: index, hash: state.Digest(content.Data), before: now}
			index++
			if content.Remove {
				f.write = now.Exists
			} else {
				// Mode and owner are not compared: an existing file keeps its
				// own, whoever set them.
				f.write = !now.Exists || now.Hash != f.hash
			}
			if f.write && now.Exists {
				recorded, known, pending := "", false, false
				if previous != nil {
					recorded, known = previous.Files[content.Path]
					var hash string
					hash, pending = previous.Pending[content.Path]
					pending = pending && hash == now.Hash
				}
				switch {
				case pending:
					// Written by an interrupted run.
				case known && recorded != now.Hash:
					changed.Files = append(changed.Files, state.FileDrift{Path: content.Path, Changes: []string{"content differs from the version xcertm last published"}})
				case !known && !legacy && !plan.AllowExisting && !force:
					// A journal of the earlier model proves these files are ours.
					untracked = append(untracked, content.Path)
				}
			} else if f.write && previous != nil && previous.Published {
				if _, known := previous.Files[content.Path]; known {
					changed.Files = append(changed.Files, state.FileDrift{Path: content.Path, Changes: []string{"file is missing (xcertm published it)"}})
				}
			}
			out[i] = append(out[i], f)
		}
	}
	if len(untracked) > 0 {
		return nil, &state.DriftError{
			Summary: "untracked existing deployment files would be overwritten",
			Files:   driftList(untracked, "exists, but xcertm has never published it"),
			Hint:    "`xcertm deploy --force` adopts and overwrites them; otherwise choose another directory or file name",
		}
	}
	if len(changed.Files) > 0 {
		if !plan.OverwriteChanged && !force {
			changed.Hint = "if this change is expected, `xcertm deploy --force` overwrites these files; otherwise identify the other writer first (another tool or another destination sharing these files)"
			return nil, changed
		}
		changed.Summary += "; overwriting them"
		s.report("warning: %s", changed.Error())
	}
	return out, nil
}

func driftList(paths []string, change string) []state.FileDrift {
	out := make([]state.FileDrift, 0, len(paths))
	for _, path := range paths {
		out = append(out, state.FileDrift{Path: path, Changes: []string{change}})
	}
	return out
}

// write publishes one file atomically. An existing file keeps its mode and
// owner; a new one is private to the executing user.
func (s *Session) write(f file) error {
	now, err := state.Inspect(f.Path)
	if err != nil {
		return err
	}
	if now != f.before {
		return &state.DriftError{
			Summary: "deployment file changed while xcertm was publishing",
			Files:   []state.FileDrift{{Path: f.Path, Changes: state.DescribeChanges(f.before, now)}},
			Hint:    "another process is writing these files; stop it, then rerun",
		}
	}
	if f.Remove {
		if err := os.Remove(f.Path); err != nil {
			return err
		}
		return state.SyncDir(filepath.Dir(f.Path))
	}
	metadata := now
	if !now.Exists {
		metadata = state.Snapshot{Mode: 0600, UID: os.Geteuid(), GID: os.Getegid()}
	}
	return state.AtomicWrite(f.Path, f.Data, metadata)
}

// reportAssignments logs services that appeared or disappeared since the last
// publication. Order is DSM's and is not significant.
func (s *Session) reportAssignments(previous, next *state.Receipt) {
	if previous == nil {
		return
	}
	names := func(r *state.Receipt) []string {
		out := make([]string, 0, len(r.Services))
		for _, service := range r.Services {
			out = append(out, service.Name)
		}
		return out
	}
	before, after := names(previous), names(next)
	if added := difference(after, before); len(added) > 0 {
		s.report("services added since the last deployment: %s", strings.Join(added, ", "))
	}
	if removed := difference(before, after); len(removed) > 0 {
		s.report("services no longer assigned, left untouched: %s", strings.Join(removed, ", "))
	}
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

// activate runs each pending service callback, checkpointing the receipt
// after each one. A service-local failure is recorded and does not stop the
// others; any other error stops immediately. It reports whether any callback
// was attempted.
func (s *Session) activate(ctx context.Context, r *state.Receipt, plan Plan, files [][]file) (bool, error) {
	batches := map[string]int{}
	for i, batch := range plan.Batches {
		if batch.Reload != "" {
			batches[batch.Reload] = i
		}
	}
	attempted := false
	var failures error
	for i := range r.Services {
		service := &r.Services[i]
		// deploy marked every service needing activation as pending.
		if service.Activation != state.ActivationPending {
			continue
		}
		if err := checkPublished(files[batches[service.Name]]); err != nil {
			return attempted, errors.Join(failures, err)
		}
		activator, ok := s.target.(Activator)
		if !ok {
			return attempted, errors.New("target does not support service activation")
		}
		if err := ctx.Err(); err != nil {
			return attempted, errors.Join(failures, err)
		}
		attempted = true
		err := activator.Activate(ctx, service.Name)
		var local *state.ActivationError
		switch {
		case err == nil:
			service.Activation = state.ActivationSucceeded
		case errors.Is(err, state.ErrNoActivation):
			service.Activation = state.ActivationNotAvailable
		case errors.As(err, &local):
			service.Activation, service.Error = state.ActivationFailed, err.Error()
			if !local.Attempted {
				service.Activation = state.ActivationUnavailable
			}
			failures = errors.Join(failures, fmt.Errorf("activate %s: %w", service.Name, err))
			if err := s.receipts.Save(r); err != nil {
				return attempted, errors.Join(failures, err)
			}
			continue
		default:
			return attempted, errors.Join(failures, fmt.Errorf("activate %s: %w", service.Name, err))
		}
		if err := s.boundary(ctx, "reload-"+service.Name); err != nil {
			return attempted, errors.Join(failures, err)
		}
		if err := s.receipts.Save(r); err != nil {
			return attempted, errors.Join(failures, err)
		}
		if err := s.boundary(ctx, "group-"+service.Name); err != nil {
			return attempted, errors.Join(failures, err)
		}
	}
	return attempted, failures
}

// checkPublished verifies a service's files just before its callback runs, so
// that a service is never activated on material xcertm did not publish.
func checkPublished(files []file) error {
	changed := &state.DriftError{
		Summary: "service files changed after publication; activation stopped",
		Hint:    "another process is writing these files; stop it, then rerun",
	}
	for _, f := range files {
		now, err := state.Inspect(f.Path)
		if err != nil {
			return err
		}
		switch {
		case f.Remove && now.Exists:
			changed.Files = append(changed.Files, state.FileDrift{Path: f.Path, Changes: []string{"file is present (xcertm removed it)"}})
		case !f.Remove && !now.Exists:
			changed.Files = append(changed.Files, state.FileDrift{Path: f.Path, Changes: []string{"file is missing (xcertm published it)"}})
		case !f.Remove && now.Hash != f.hash:
			changed.Files = append(changed.Files, state.FileDrift{Path: f.Path, Changes: []string{"content differs from the version xcertm published"}})
		}
	}
	if len(changed.Files) > 0 {
		return changed
	}
	return nil
}
