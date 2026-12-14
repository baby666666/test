package builder

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

type cachedInvitation struct {
	SchemaVersion int        `json:"schema_version"`
	WorkerURL     string     `json:"worker_url"`
	Request       StartInput `json:"request"`
	Mode          string     `json:"mode"`
	ExpiresAt     int64      `json:"expires_at"`
	Bootstrap     Bootstrap  `json:"bootstrap"`
	ReleaseState  string     `json:"release_state,omitempty"`
}

var invitationFile = regexp.MustCompile(`^(android|ios)-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\.json$`)

func privateOwned(info os.FileInfo, directory bool) bool {
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(owner.Uid) == os.Geteuid() && info.Mode().Perm()&0077 == 0 &&
		((directory && info.IsDir()) || (!directory && info.Mode().IsRegular()))
}

func readInvitation(path string) (cachedInvitation, error) {
	var value cachedInvitation
	info, err := os.Lstat(path)
	if err != nil {
		return value, err
	}
	if !privateOwned(info, false) {
		return value, errors.New("mobile invitation cache must be a private regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return value, err
	}
	defer f.Close()
	if err = Decode(f, &value); err != nil {
		return value, err
	}
	shape := value.Bootstrap
	shape.CAPEM = "" // Expired CA material must not prevent unused-invite cleanup.
	if value.SchemaVersion != 1 || shape.Validate() != nil || len(value.Bootstrap.CAPEM) > 8192 ||
		(value.ReleaseState != "" && value.ReleaseState != "released" && value.ReleaseState != "consumed") ||
		ValidateMobileRequest(value.Request, "router", value.Mode) != nil {
		return value, errors.New("saved mobile invitation is invalid")
	}
	return value, nil
}

// CachedBootstrap persists the one-device invite before contacting the worker.
// Retrying the same UI request therefore reuses exactly the same activation
// document. A change of paired origin, label, platform or mode is rejected.
// Only the fixed CLI supplies create; no command or remote address comes from
// the browser. Expired IDs require a new explicit UI request.
func CachedBootstrap(configPath, workerURL string, input StartInput, mode string,
	create func() (Bootstrap, error)) (Bootstrap, int64, error) {
	if ValidateMobileRequest(input, "router", mode) != nil || !filepath.IsAbs(configPath) {
		return Bootstrap{}, 0, errors.New("invalid bound mobile build request")
	}
	if origin, err := NormalizeURL(workerURL); err != nil || origin != workerURL {
		return Bootstrap{}, 0, errors.New("invalid paired mobile builder origin")
	}
	parent := filepath.Dir(configPath)
	info, err := os.Lstat(parent)
	if err != nil || !privateOwned(info, true) {
		return Bootstrap{}, 0, errors.New("builder settings directory must be private and owned by this service")
	}
	directory := filepath.Join(parent, "build-invites")
	if err = os.MkdirAll(directory, 0700); err != nil {
		return Bootstrap{}, 0, err
	}
	info, err = os.Lstat(directory)
	if err != nil || !privateOwned(info, true) {
		return Bootstrap{}, 0, errors.New("mobile invitation directory must be private and owned by this service")
	}
	fd, err := syscall.Open(filepath.Join(directory, "cache.lock"), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return Bootstrap{}, 0, err
	}
	lock := os.NewFile(uintptr(fd), "mobile invitation lock")
	defer lock.Close()
	info, err = lock.Stat()
	if err != nil || !privateOwned(info, false) {
		return Bootstrap{}, 0, errors.New("mobile invitation lock must be private")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return Bootstrap{}, 0, errors.New("mobile activation is being prepared; retry the same request")
	}
	path := filepath.Join(directory, input.Kind+"-"+input.RequestID+".json")
	previous, err := readInvitation(path)
	if err == nil {
		if previous.WorkerURL != workerURL || previous.Request != input || previous.Mode != mode {
			return Bootstrap{}, 0, errors.New("request ID is already bound to different build or activation parameters")
		}
		if previous.ExpiresAt <= time.Now().Unix() {
			return Bootstrap{}, 0, errors.New("this build invitation has expired; create a new build request")
		}
		if previous.ReleaseState != "" {
			return Bootstrap{}, 0, errors.New("this failed build invitation was released or used; create a new build request")
		}
		if err = previous.Bootstrap.Validate(); err != nil {
			return Bootstrap{}, 0, err
		}
		return previous.Bootstrap, previous.ExpiresAt, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return Bootstrap{}, 0, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return Bootstrap{}, 0, err
	}
	active := 0
	for _, entry := range entries {
		if !invitationFile.MatchString(entry.Name()) {
			continue
		}
		saved, readErr := readInvitation(filepath.Join(directory, entry.Name()))
		if readErr != nil {
			return Bootstrap{}, 0, errors.New("an existing mobile invitation cache record is unreadable")
		}
		if saved.ExpiresAt <= time.Now().Unix() {
			if err = os.Remove(filepath.Join(directory, entry.Name())); err != nil {
				return Bootstrap{}, 0, err
			}
		} else {
			active++
		}
	}
	if active >= 128 {
		return Bootstrap{}, 0, errors.New("too many unexpired mobile build invitations; wait for expiry")
	}
	expires := time.Now().Add(24 * time.Hour).Unix()
	bootstrap, err := create()
	if err != nil {
		return Bootstrap{}, 0, err
	}
	if err = bootstrap.Validate(); err != nil {
		return Bootstrap{}, 0, err
	}
	value := cachedInvitation{SchemaVersion: 1, WorkerURL: workerURL, Request: input, Mode: mode, ExpiresAt: expires, Bootstrap: bootstrap}
	b, err := json.Marshal(value)
	if err != nil {
		return Bootstrap{}, 0, err
	}
	f, err := os.CreateTemp(directory, ".invitation-*.tmp")
	if err != nil {
		return Bootstrap{}, 0, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(b, '\n')); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return Bootstrap{}, 0, err
	}
	if closeErr != nil {
		return Bootstrap{}, 0, closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return Bootstrap{}, 0, err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return Bootstrap{}, 0, err
	}
	defer dir.Close()
	if err = dir.Sync(); err != nil {
		return Bootstrap{}, 0, err
	}
	return bootstrap, expires, nil
}

// ReleaseCachedBootstrap only acts on the request already bound to this local
// cache and worker origin. A callback failure preserves the invite for a later
// status refresh or its normal expiry; no unknown in-flight job is cancelled.
func ReleaseCachedBootstrap(configPath, workerURL string, input StartInput,
	release func(Bootstrap) (string, error)) (string, error) {
	if !filepath.IsAbs(configPath) || !jobPattern.MatchString(input.RequestID) || (input.Kind != "android" && input.Kind != "ios") || !labelPattern.MatchString(input.Label) {
		return "pending", errors.New("invalid mobile cleanup request")
	}
	directory := filepath.Join(filepath.Dir(configPath), "build-invites")
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return "none", nil
	}
	if err != nil || !privateOwned(info, true) {
		return "pending", errors.New("invitation cache is unavailable")
	}
	fd, err := syscall.Open(filepath.Join(directory, "cache.lock"), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return "pending", err
	}
	lock := os.NewFile(uintptr(fd), "mobile invitation lock")
	defer lock.Close()
	info, err = lock.Stat()
	if err != nil || !privateOwned(info, false) {
		return "pending", errors.New("invitation lock is unavailable")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return "pending", err
	}
	path := filepath.Join(directory, input.Kind+"-"+input.RequestID+".json")
	value, err := readInvitation(path)
	if errors.Is(err, os.ErrNotExist) {
		return "none", nil
	}
	if err != nil {
		return "pending", err
	}
	if value.WorkerURL != workerURL || value.Request != input {
		return "pending", errors.New("invitation cleanup does not match its paired worker")
	}
	if value.ReleaseState != "" {
		return value.ReleaseState, nil
	}
	if value.ExpiresAt <= time.Now().Unix() {
		return "expired", nil
	}
	state, err := release(value.Bootstrap)
	if err != nil {
		return "pending", err
	}
	if state != "released" && state != "consumed" {
		return "pending", errors.New("local service did not confirm invitation cleanup")
	}
	value.ReleaseState = state
	data, err := json.Marshal(value)
	if err != nil {
		return "pending", err
	}
	f, err := os.CreateTemp(directory, ".invitation-*.tmp")
	if err != nil {
		return "pending", err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(data, '\n')); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return "pending", err
	}
	if closeErr != nil {
		return "pending", closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return "pending", err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return "pending", err
	}
	defer dir.Close()
	if err = dir.Sync(); err != nil {
		return "pending", err
	}
	return state, nil
}
