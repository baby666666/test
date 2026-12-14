package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/baby666666/test/nativelink/router/internal/builder"
)

// This is an in-process local HTTP contract fixture. Production Unix-socket
// connectivity is covered separately by the firmware VM integration gate.
func localActivationFixture(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	directory := t.TempDir()
	os.Chmod(directory, 0700)
	socket := filepath.Join(directory, "admin.sock")
	releases := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/admin/devices":
			w.Write([]byte(`[]`))
		case "/admin/invites":
			json.NewEncoder(w).Encode(builder.Bootstrap{SchemaVersion: 1, APIURL: "https://router.example:19443", Invite: strings.Repeat("A", 43), DisplayName: "NativeLink"})
		case "/admin/invites/release":
			releases.Add(1)
			w.Write([]byte(`{"released":true,"consumed":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	previousDial := dialLocalMobileService
	dialLocalMobileService = func(ctx context.Context, requested string) (net.Conn, error) {
		if requested != socket {
			t.Errorf("unexpected local socket: %s", requested)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	t.Cleanup(func() { dialLocalMobileService = previousDial; server.Close() })
	settingsFile := filepath.Join(directory, "settings.json")
	data, _ := json.Marshal(settings{APIURL: "https://router.example:19443", AdminSocket: socket})
	if err := os.WriteFile(settingsFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	return settingsFile, releases
}

func TestLocalActivationOnlyWhenServiceIsConfigured(t *testing.T) {
	path, _ := localActivationFixture(t)
	if !mobileBindingAvailable(path) {
		t.Fatal("running local service not detected")
	}
	bootstrap, err := createMobileBootstrap(path, "lend")
	if err != nil || bootstrap.APIURL != "https://router.example:19443" {
		t.Fatal("local activation failed", err)
	}
	if mobileBindingAvailable(path + ".absent") {
		t.Fatal("unconfigured router claimed binding available")
	}
	if _, err = createMobileBootstrap(path+".absent", "lend"); err == nil {
		t.Fatal("unconfigured router issued activation")
	}
}

func TestFailedMobileStatusReclaimsOnlyMatchingPrivateInvite(t *testing.T) {
	settingsPath, releases := localActivationFixture(t)
	configPath := filepath.Join(filepath.Dir(settingsPath), "builder-android.json")
	input := builder.StartInput{RequestID: "11111111-2222-4333-8444-555555555555", Kind: "android", Label: "test"}
	bootstrap, _, err := builder.CachedBootstrap(configPath, "https://worker.example", input, "lend", func() (builder.Bootstrap, error) { return createMobileBootstrap(settingsPath, "lend") })
	if err != nil {
		t.Fatal(err)
	}
	job := map[string]any{"request_id": input.RequestID, "kind": "android", "label": "test", "state": "queued", "activation": "router"}
	wrap := func() json.RawMessage { data, _ := json.Marshal(map[string]any{"job": job}); return data }
	cleanupFailedMobileJobs(wrap(), false, configPath, "https://worker.example", "android", settingsPath)
	if releases.Load() != 0 {
		t.Fatal("in-flight invite was reclaimed")
	}
	job["state"] = "failed"
	wrong := cleanupFailedMobileJobs(wrap(), false, configPath, "https://other.example", "android", settingsPath)
	if releases.Load() != 0 || !strings.Contains(string(wrong), `"activation_cleanup":"pending"`) {
		t.Fatal("cross-origin cleanup occurred")
	}
	result := cleanupFailedMobileJobs(wrap(), false, configPath, "https://worker.example", "android", settingsPath)
	if releases.Load() != 1 || !strings.Contains(string(result), `"activation_cleanup":"released"`) || strings.Contains(string(result), bootstrap.Invite) {
		t.Fatal("private cleanup outcome invalid")
	}
	cleanupFailedMobileJobs(wrap(), false, configPath, "https://worker.example", "android", settingsPath)
	if releases.Load() != 1 {
		t.Fatal("cleanup repeat was not idempotent")
	}
}
