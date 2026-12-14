package builder

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const testJob = "11111111-2222-4333-8444-555555555555"

func str(s string) *string { return &s }

func TestConfigurePrivateAtomicAndTokenIsolation(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "config.json")
	p, err := Configure(path, ConfigInput{URL: "https://Builder.example:9444/", Token: str(testToken)})
	if err != nil || !p.Configured || p.URL != "https://builder.example:9444" {
		t.Fatalf("configure: %#v %v", p, err)
	}
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), testToken) {
		t.Fatal("public settings expose token")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("private settings permissions")
	}
	if _, err := Configure(path, ConfigInput{URL: p.URL, Token: str("")}); err != nil {
		t.Fatalf("same-origin token retention: %v", err)
	}
	before, _ := os.ReadFile(path)
	if _, err := Configure(path, ConfigInput{URL: "https://changed.example"}); err == nil {
		t.Fatal("cross-origin token reuse accepted")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("failed configuration changed private file")
	}
	if _, err := Configure(path, ConfigInput{URL: "https://changed.example", Token: str(strings.Repeat("b", 64))}); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || loaded.Token == testToken {
		t.Fatal("new origin did not receive new credential")
	}
}

func TestConfigInputBoundaries(t *testing.T) {
	for _, raw := range []string{"http://host", "https://a@host", "https://host/path", "https://host?x=1", "https://host?", "https://host#x", "https://host:0", "https://host:65536", " https://host", "https://[fe80::1%25eth0]"} {
		if _, err := NormalizeURL(raw); err == nil {
			t.Errorf("accepted invalid origin %q", raw)
		}
	}
	for _, body := range []string{`{"url":"https://host","unknown":1}`, `{} {}`, strings.Repeat(" ", MaxJSON+1)} {
		var input ConfigInput
		if err := Decode(strings.NewReader(body), &input); err == nil {
			t.Error("accepted invalid JSON input")
		}
	}
	path := filepath.Join(t.TempDir(), "missing.json")
	p, err := Inspect(path)
	if err != nil || p.Configured || p.RecipeID != RecipeID {
		t.Fatal("unconfigured router should support the build page")
	}
	if err := os.WriteFile(path, []byte(`{}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("world-readable secret settings accepted")
	}
}

func TestConfigurationRefusesUnsafeDirectoryAndLock(t *testing.T) {
	parent := t.TempDir()
	input := ConfigInput{URL: "https://builder.example", Token: str(testToken)}
	path := filepath.Join(parent, "builder.json")
	if err := os.Chmod(parent, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Configure(path, input); err == nil {
		t.Fatal("nonprivate directory accepted")
	}
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(parent, "must-not-change")
	if err := os.WriteFile(target, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".lock"); err != nil {
		t.Fatal(err)
	}
	if _, err := Configure(path, input); err == nil {
		t.Fatal("symlink lock accepted")
	}
	content, _ := os.ReadFile(target)
	if string(content) != "unchanged" {
		t.Fatal("linked file changed")
	}
}

func newTLSClient(t *testing.T, handler http.Handler) (*Client, *httptest.Server) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	client, err := New(Config{URL: server.URL, Token: testToken, CAPEM: ca})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client, server
}

func TestTLSAuthAndStrictBuildRequests(t *testing.T) {
	seen := 0
	client, server := newTLSClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen++
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Error("missing bearer credential")
		}
		if r.URL.Path == "/v1/builds" && r.Method == "POST" {
			var input StartInput
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.RequestID != testJob || input.Kind != "router" {
				t.Error("invalid transmitted build request")
			}
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jobs":[]}`)
	}))
	ctx := context.Background()
	if _, err := client.Jobs(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Start(ctx, StartInput{testJob, "router", "V1_1-NativeLink-test"}); err != nil {
		t.Fatal(err)
	}
	for _, v := range []StartInput{{testJob, "shell", "test"}, {testJob, "router", "../../evil"}, {"../x", "router", "test"}} {
		if _, err := client.Start(ctx, v); err == nil {
			t.Fatal("accepted arbitrary build request")
		}
	}
	if seen != 2 {
		t.Fatal("invalid requests reached worker")
	}
	untrusted, err := New(Config{URL: server.URL, Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	defer untrusted.Close()
	if _, err := untrusted.Jobs(ctx); err == nil {
		t.Fatal("untrusted TLS certificate accepted")
	}
}

func TestRefuseWorkerRedirectAndErrorLeak(t *testing.T) {
	client, _ := newTLSClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://unconfigured.example/collect", http.StatusTemporaryRedirect)
	}))
	if _, err := client.Jobs(context.Background()); err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatal("redirect was not safely refused")
	}
	errClient, _ := newTLSClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, testToken)
	}))
	if _, err := errClient.Jobs(context.Background()); err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatal("worker error leaked response body")
	}
}

func TestDownloadTicketBoundToConfiguredOrigin(t *testing.T) {
	path := "/downloads/" + strings.Repeat("A", 43)
	expires := time.Now().Unix() + 600
	client, server := newTLSClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/builds/"+testJob+"/download" {
			t.Error("unexpected download grant request")
		}
		json.NewEncoder(w).Encode(map[string]any{"download_path": path, "expires_at": expires})
	}))
	download, err := client.Download(context.Background(), testJob, "firmware.bin")
	if err != nil || download.URL != server.URL+path {
		t.Fatalf("download: %#v %v", download, err)
	}
	for _, badPath := range []string{"https://other.example/file", "//other.example/file", "/downloads/../private", "/downloads/" + strings.Repeat("A", 43) + "?token=" + testToken} {
		path = badPath
		if _, err := client.Download(context.Background(), testJob, "firmware.bin"); err == nil {
			t.Fatal("unscoped download URL accepted")
		}
	}
	path = "/downloads/" + strings.Repeat("A", 43)
	expires = time.Now().Unix() + 86400
	if _, err := client.Download(context.Background(), testJob, "firmware.bin"); err == nil {
		t.Fatal("long-lived download URL accepted")
	}
	for _, artifact := range []string{"../../private", "/etc/shadow", "firmware.bin?x=1", "two files"} {
		if _, err := client.Download(context.Background(), testJob, artifact); err == nil {
			t.Error("unsafe artifact accepted")
		}
	}
}

func TestClientRejectsOversizedAndNonJSONResponse(t *testing.T) {
	for _, body := range []string{"<html>login</html>", strings.Repeat("x", (1<<20)+1)} {
		client, _ := newTLSClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		if _, err := client.Jobs(context.Background()); err == nil {
			t.Error("invalid response accepted")
		}
	}
}
