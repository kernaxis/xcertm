// Package filesystem publishes certificate material in an existing directory.
package filesystem

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/kernaxis/xcertm/internal/deploy"
	"github.com/kernaxis/xcertm/internal/domain"
	"github.com/kernaxis/xcertm/internal/state"
)

type Config struct {
	DestinationID   string
	Directory       string
	KeyFile         string
	CertificateFile string
}

type target struct{ config Config }

func Open(stateRoot string, config Config) (*deploy.Session, error) {
	dir, err := filepath.Abs(config.Directory)
	if err != nil {
		return nil, err
	}
	if config.Directory == "" {
		return nil, fmt.Errorf("filesystem directory is required")
	}
	config.Directory = dir
	if config.KeyFile == "" {
		config.KeyFile = "privkey.pem"
	}
	if config.CertificateFile == "" {
		config.CertificateFile = "fullchain.pem"
	}
	for _, name := range []string{config.KeyFile, config.CertificateFile} {
		if name == "." || name == ".." || filepath.Base(name) != name || strings.HasPrefix(name, ".xcertm") || strings.ContainsAny(name, "\\\x00") {
			return nil, fmt.Errorf("invalid filesystem output filename")
		}
	}
	if config.KeyFile == config.CertificateFile {
		return nil, fmt.Errorf("filesystem output filenames must be distinct")
	}
	return deploy.Open(stateRoot, &target{config})
}

func (t *target) Binding() deploy.Binding {
	c := t.config
	return deploy.Binding{DestinationID: c.DestinationID, Kind: "filesystem", Resource: c.Directory, Configuration: state.Digest([]byte(c.KeyFile + "\x00" + c.CertificateFile)), LockName: ".xcertm.lock"}
}

func (t *target) Plan(g domain.Generation) (deploy.Plan, error) {
	m, err := deploy.Render(g)
	if err != nil {
		return deploy.Plan{}, err
	}
	c := t.config
	return deploy.Plan{Target: c.Directory, Batches: []state.Batch{{Name: "files", Files: []state.Content{
		{Path: filepath.Join(c.Directory, c.KeyFile), Data: m.PrivateKey, Private: true},
		{Path: filepath.Join(c.Directory, c.CertificateFile), Data: m.Fullchain},
	}}}}, nil
}
