package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/baby666666/test/nativelink/router/internal/native"
)

type Invite struct {
	Expires  int64  `json:"expires"`
	DeviceID string `json:"device_id,omitempty"`
	Mode     string `json:"mode"`
}

type State struct {
	Version int                       `json:"version"`
	Invites map[string]*Invite        `json:"invites"`
	Devices map[string]*native.Device `json:"devices"`
}

type Store struct {
	Path  string
	State State
}

func OpenStore(path string) (*Store, error) {
	s := &Store{Path: path, State: State{Version: 1, Invites: map[string]*Invite{}, Devices: map[string]*native.Device{}}}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 32<<20))
	if err = d.Decode(&s.State); err != nil {
		return nil, fmt.Errorf("invalid state file: %w", err)
	}
	var extra any
	if err = d.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing state data")
	}
	if s.State.Version != 1 || s.State.Invites == nil || s.State.Devices == nil {
		return nil, errors.New("unsupported state file")
	}
	for id, device := range s.State.Devices {
		if device == nil || device.ID != id || !idPattern.MatchString(id) {
			return nil, errors.New("invalid device record")
		}
	}
	return s, nil
}

// Save is called under Service.mu, including native provisioning checkpoints.
// The state includes client private configurations and is never an export file.
func (s *Store) Save() error {
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.State, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".nativelink-state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, s.Path); err != nil {
		return err
	}
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer df.Close()
	return df.Sync()
}
