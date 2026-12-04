package deploy

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/kernaxis/xcertm/internal/state"
)

// legacyOwnersName is the per-resource registry of unfinished operations kept
// by the earlier write-ahead model. Convergent publication has nothing to
// resume, so a destination drops its own entry the first time it runs.
const legacyOwnersName = ".xcertm-pending"

// releaseLegacyOwnership removes this store's entry from the legacy registry
// under the resource lock. Entries of other destinations are kept for them to
// release. An unreadable registry is reported and left untouched.
func (s *Session) releaseLegacyOwnership() error {
	path := filepath.Join(s.binding.Resource, legacyOwnersName)
	snapshot, err := state.Inspect(path)
	if err != nil || !snapshot.Exists {
		return err
	}
	data, err := state.ReadPrivate(path)
	if err != nil {
		return err
	}
	var registry struct {
		Version int               `json:"version"`
		Store   string            `json:"store"`
		Owners  []json.RawMessage `json:"owners"`
	}
	if err := json.Unmarshal(data, &registry); err != nil {
		s.report("left unreadable legacy ownership registry %s in place: %v", path, err)
		return nil
	}
	keep := []json.RawMessage{}
	if registry.Version == 0 {
		if registry.Store != s.receipts.Dir {
			return nil
		}
	} else {
		for _, raw := range registry.Owners {
			var owner struct {
				Store string `json:"store"`
			}
			if err := json.Unmarshal(raw, &owner); err != nil || owner.Store != s.receipts.Dir {
				keep = append(keep, raw)
			}
		}
		if len(keep) == len(registry.Owners) {
			return nil
		}
	}
	if len(keep) == 0 {
		if err := os.Remove(path); err != nil {
			return err
		}
		return state.SyncDir(s.binding.Resource)
	}
	data, err = json.Marshal(struct {
		Version int               `json:"version"`
		Owners  []json.RawMessage `json:"owners"`
	}{registry.Version, keep})
	if err != nil {
		return err
	}
	return state.WritePrivate(path, data)
}

// retireLegacyState runs once per destination, before its first convergent
// publication.
func (s *Session) retireLegacyState() error {
	retired, err := s.receipts.RetireLegacyJournal()
	if err != nil {
		return err
	}
	if retired != "" {
		s.report("retired deployment journal of an earlier xcertm version to %s; files are republished and services reactivated once", retired)
	}
	return s.releaseLegacyOwnership()
}
