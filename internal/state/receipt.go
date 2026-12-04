package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ReceiptVersion is the only receipt format this binary reads or writes.
const ReceiptVersion = 1

const (
	receiptName = "receipt.json"
	// Journals written by the earlier write-ahead deployment model. They are
	// retired, never replayed: the convergent model republishes instead.
	legacyJournalName = "current.json"
	legacyRetiredName = "legacy-journal.json"
	maxReceiptSize    = 8 << 20
)

// Content is one file of a deployment batch.
type Content struct {
	Path string
	Data []byte
	// Remove deletes the file instead of writing it (an empty chain).
	Remove bool
	// Private marks key material whose existing permissions must stay safe.
	Private bool
}

// Batch groups the files of one service. Reload names its activation callback.
type Batch struct {
	Name   string
	Files  []Content
	Reload string
}

// ActivationError identifies a service-local failure. Integrity, configuration
// conflicts and cancellation must remain ordinary errors and stop deployment.
type ActivationError struct {
	Err       error
	Attempted bool
}

func (e *ActivationError) Error() string { return e.Err.Error() }
func (e *ActivationError) Unwrap() error { return e.Err }

// ErrNoActivation records publication without claiming a callback was run.
var ErrNoActivation = errors.New("no activation callback declared or available")

// Activation results recorded per service.
const (
	ActivationPending      = "pending"
	ActivationSucceeded    = "callback-succeeded"
	ActivationFailed       = "callback-failed"
	ActivationUnavailable  = "unavailable"
	ActivationNotAvailable = "not-available"
)

// ServiceRecord is the latest observed outcome of one service's activation.
type ServiceRecord struct {
	Name       string `json:"name"`
	Activation string `json:"activation"`
	Error      string `json:"error,omitempty"`
}

// Settled reports whether the service needs no further activation attempt.
func (r ServiceRecord) Settled() bool {
	return r.Activation == ActivationSucceeded || r.Activation == ActivationNotAvailable
}

// Receipt records only what the destination cannot show by itself: which
// generation was published there, the digest of each file written (to tell a
// third-party change from a normal update) and each service's activation
// outcome. It is private operational state, not a configuration format, and it
// is not a write-ahead journal: files are re-rendered from the stored
// generation on every run, never replayed from it.
type Receipt struct {
	Version       int               `json:"version"`
	OperationID   string            `json:"operation_id"`
	DestinationID string            `json:"destination_id"`
	CertificateID string            `json:"certificate_id"`
	GenerationID  string            `json:"generation_id"`
	Fingerprint   string            `json:"fingerprint"`
	Kind          string            `json:"kind"`
	Resource      string            `json:"resource"`
	Configuration string            `json:"configuration"`
	Target        string            `json:"target"`
	Published     bool              `json:"published"`
	Files         map[string]string `json:"files"`
	// Pending holds the digests being written by an unfinished publication, so
	// that a crash midway is not later mistaken for a third-party change.
	Pending  map[string]string `json:"pending,omitempty"`
	Services []ServiceRecord   `json:"services,omitempty"`
}

// Completed reports whether every file was published and every service settled.
func (r *Receipt) Completed() bool {
	if !r.Published {
		return false
	}
	for _, s := range r.Services {
		if !s.Settled() {
			return false
		}
	}
	return true
}

// Service returns the recorded outcome of a service, if any.
func (r *Receipt) Service(name string) (ServiceRecord, bool) {
	for _, s := range r.Services {
		if s.Name == name {
			return s, true
		}
	}
	return ServiceRecord{}, false
}

func (r *Receipt) check() error {
	if r.Version != ReceiptVersion {
		return fmt.Errorf("unsupported deployment receipt version %d (this binary reads version %d)", r.Version, ReceiptVersion)
	}
	for _, value := range []string{r.OperationID, r.DestinationID, r.CertificateID, r.GenerationID, r.Fingerprint, r.Kind, r.Resource, r.Configuration, r.Target} {
		if strings.TrimSpace(value) == "" {
			return errors.New("incomplete deployment receipt identity")
		}
	}
	for _, files := range []map[string]string{r.Files, r.Pending} {
		for path, hash := range files {
			if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(hash) != 64 {
				return errors.New("invalid deployment receipt file entry")
			}
		}
	}
	seen := map[string]bool{}
	for _, s := range r.Services {
		if s.Name == "" || seen[s.Name] {
			return errors.New("invalid deployment receipt service entry")
		}
		seen[s.Name] = true
		switch s.Activation {
		case ActivationPending, ActivationSucceeded, ActivationFailed, ActivationUnavailable, ActivationNotAvailable:
		default:
			return fmt.Errorf("invalid activation result %q for %s", s.Activation, s.Name)
		}
	}
	return nil
}

// ReceiptStore reads and writes one destination's receipt.
type ReceiptStore struct{ Dir string }

func (s ReceiptStore) path() string { return filepath.Join(s.Dir, receiptName) }

// Load returns nil when no receipt has been written yet.
func (s ReceiptStore) Load() (*Receipt, error) {
	snapshot, err := Inspect(s.path())
	if err != nil || !snapshot.Exists {
		return nil, err
	}
	data, err := ReadPrivate(s.path())
	if err != nil {
		return nil, err
	}
	if len(data) > maxReceiptSize {
		return nil, errors.New("deployment receipt exceeds size limit")
	}
	var r Receipt
	if err := Decode(data, &r); err != nil {
		return nil, fmt.Errorf("invalid deployment receipt %s: %w", s.path(), err)
	}
	if err := r.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", s.path(), err)
	}
	return &r, nil
}

func (s ReceiptStore) Save(r *Receipt) error {
	r.Version = ReceiptVersion
	if err := r.check(); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(data) > maxReceiptSize {
		return errors.New("deployment receipt exceeds size limit")
	}
	return WritePrivate(s.path(), data)
}

// HasLegacyJournal reports a journal from the earlier deployment model, live
// or already retired. Its presence proves an earlier deployment happened.
func (s ReceiptStore) HasLegacyJournal() (bool, error) {
	for _, name := range []string{legacyJournalName, legacyRetiredName} {
		snapshot, err := Inspect(filepath.Join(s.Dir, name))
		if err != nil {
			return false, err
		}
		if snapshot.Exists {
			return true, nil
		}
	}
	return false, nil
}

// RetireLegacyJournal renames a journal from the earlier model so that it is
// kept for diagnosis but never replayed, including by an older binary. It
// returns the retired path, or "" when there was nothing to retire.
func (s ReceiptStore) RetireLegacyJournal() (string, error) {
	from := filepath.Join(s.Dir, legacyJournalName)
	snapshot, err := Inspect(from)
	if err != nil || !snapshot.Exists {
		return "", err
	}
	to := filepath.Join(s.Dir, legacyRetiredName)
	for i := 1; ; i++ {
		existing, err := Inspect(to)
		if err != nil {
			return "", err
		}
		if !existing.Exists {
			break
		}
		to = filepath.Join(s.Dir, fmt.Sprintf("legacy-journal-%d.json", i))
	}
	if err := os.Rename(from, to); err != nil {
		return "", err
	}
	return to, SyncDir(s.Dir)
}

func Decode(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing state data")
	}
	return nil
}
