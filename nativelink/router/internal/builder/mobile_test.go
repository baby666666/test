package builder

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mobileFixture() Bootstrap {
	return Bootstrap{SchemaVersion: 1, APIURL: "https://router.example:19443", Invite: strings.Repeat("A", 43), DisplayName: "我的路由器"}
}

func TestSeparatePlatformConfigAndTargetGate(t *testing.T) {
	seen := map[string]bool{}
	for _, kind := range []string{"router", "android", "ios"} {
		path, err := DefaultConfigFor(kind)
		if err != nil || seen[path] || RecipeFor(kind) == "" {
			t.Fatal("target config is not isolated")
		}
		seen[path] = true
		if kind == "router" && path != DefaultConfig {
			t.Fatal("router default was changed")
		}
	}
	if _, err := DefaultConfigFor("../../shell"); err == nil {
		t.Fatal("arbitrary target accepted")
	}
	if _, err := NewTarget(Config{URL: "https://worker.example", Token: testToken}, "shell"); err == nil {
		t.Fatal("arbitrary worker target accepted")
	}
}

func TestMobileWireRequestsRemainScopedAndPrivate(t *testing.T) {
	var received []map[string]json.RawMessage
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken || r.URL.Path != "/v1/builds" {
			t.Error("wrong fixed endpoint")
		}
		var body map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Fatal("invalid body")
		}
		received = append(received, body)
		w.Write([]byte(`{"job":{"state":"queued"}}`))
	}))
	defer server.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	client, err := NewTarget(Config{URL: server.URL, Token: testToken, CAPEM: ca}, "android")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	request := StartInput{testJob, "android", "NativeLink-android-test"}
	if _, err = client.StartMobile(context.Background(), request, "generic", nil, 0); err != nil {
		t.Fatal(err)
	}
	if len(received[0]) != 4 || string(received[0]["activation"]) != `"generic"` {
		t.Fatal("generic package leaked activation material")
	}
	bootstrap := mobileFixture()
	if _, err = client.StartMobile(context.Background(), request, "router", &bootstrap, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if len(received[1]) != 6 || len(received[1]["bootstrap"]) == 0 {
		t.Fatal("bound package omitted activation")
	}
	for _, invalid := range []struct {
		kind, activation string
		bootstrap        *Bootstrap
		expires          int64
	}{
		{"ios", "generic", nil, 0}, {"router", "generic", nil, 0}, {"android", "generic", &bootstrap, 0},
		{"android", "router", nil, 0}, {"android", "router", &bootstrap, time.Now().Add(-time.Hour).Unix()},
		{"android", "router", &bootstrap, time.Now().Add(8 * 24 * time.Hour).Unix()}, {"android", "shell", nil, 0},
	} {
		value := request
		value.Kind = invalid.kind
		if _, err = client.StartMobile(context.Background(), value, invalid.activation, invalid.bootstrap, invalid.expires); err == nil {
			t.Fatal("invalid mobile request reached worker")
		}
	}
	if len(received) != 2 {
		t.Fatal("invalid request was sent")
	}
}

func TestBoundInvitationRetriesAndFailureCleanup(t *testing.T) {
	parent := t.TempDir()
	os.Chmod(parent, 0700)
	config := filepath.Join(parent, "builder-android.json")
	request := StartInput{testJob, "android", "mobile"}
	origin := "https://android.example"
	creates := 0
	create := func() (Bootstrap, error) { creates++; return mobileFixture(), nil }
	first, expiry, err := CachedBootstrap(config, origin, request, "lend", create)
	if err != nil {
		t.Fatal(err)
	}
	second, secondExpiry, err := CachedBootstrap(config, origin, request, "lend", create)
	if err != nil || creates != 1 || first != second || expiry != secondExpiry {
		t.Fatal("network retry changed one-device activation")
	}
	for _, change := range []struct{ origin, mode, label string }{{"https://different.example", "lend", "mobile"}, {origin, "both", "mobile"}, {origin, "lend", "different"}} {
		value := request
		value.Label = change.label
		if _, _, err = CachedBootstrap(config, change.origin, value, change.mode, create); err == nil {
			t.Fatal("cached invite crossed request binding")
		}
	}
	if creates != 1 {
		t.Fatal("rejected request created an invitation")
	}
	path := filepath.Join(parent, "build-invites", request.Kind+"-"+request.RequestID+".json")
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("invitation file is not private")
	}
	state, err := ReleaseCachedBootstrap(config, origin, request, func(Bootstrap) (string, error) { return "pending", errors.New("temporarily offline") })
	if err == nil || state != "pending" {
		t.Fatal("failed cleanup falsely succeeded")
	}
	if _, _, err = CachedBootstrap(config, origin, request, "lend", create); err != nil {
		t.Fatal("unconfirmed cleanup destroyed retry identity")
	}
	calls := 0
	release := func(value Bootstrap) (string, error) {
		calls++
		if value.Invite != first.Invite {
			t.Fatal("wrong invite released")
		}
		return "released", nil
	}
	state, err = ReleaseCachedBootstrap(config, origin, request, release)
	if err != nil || state != "released" || calls != 1 {
		t.Fatal("unused invite was not released")
	}
	state, err = ReleaseCachedBootstrap(config, origin, request, release)
	if err != nil || state != "released" || calls != 1 {
		t.Fatal("cleanup is not idempotent")
	}
	if _, _, err = CachedBootstrap(config, origin, request, "lend", create); err == nil {
		t.Fatal("released failed request was reused")
	}
}

func TestInvitationCacheRefusesCrossOriginCleanupAndUnsafePaths(t *testing.T) {
	parent := t.TempDir()
	os.Chmod(parent, 0700)
	config := filepath.Join(parent, "builder-ios.json")
	request := StartInput{testJob, "ios", "mobile"}
	if _, _, err := CachedBootstrap(config, "https://ios.example", request, "both", func() (Bootstrap, error) { return mobileFixture(), nil }); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if _, err := ReleaseCachedBootstrap(config, "https://other.example", request, func(Bootstrap) (string, error) { calls++; return "released", nil }); err == nil || calls != 0 {
		t.Fatal("cross-origin cleanup accepted")
	}
	state, err := ReleaseCachedBootstrap(config, "https://ios.example", request, func(Bootstrap) (string, error) { return "consumed", nil })
	if err != nil || state != "consumed" {
		t.Fatal("consumed invitation handling failed")
	}
	state, err = ReleaseCachedBootstrap(config, "https://ios.example", request, func(Bootstrap) (string, error) { t.Fatal("consumed invite checked again"); return "", nil })
	if err != nil || state != "consumed" {
		t.Fatal("consumed status was lost")
	}
	bad := t.TempDir()
	os.Chmod(bad, 0755)
	if _, _, err = CachedBootstrap(filepath.Join(bad, "builder.json"), "https://ios.example", request, "lend", func() (Bootstrap, error) { t.Fatal("unsafe cache callback"); return Bootstrap{}, nil }); err == nil {
		t.Fatal("nonprivate cache parent accepted")
	}
}

func TestBootstrapCAOnlyAcceptsCurrentPublicCA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeCert := func(isCA bool, before, after time.Time) string {
		cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "NativeLink Test CA"}, NotBefore: before, NotAfter: after, BasicConstraintsValid: true, IsCA: isCA, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	good := makeCert(true, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if ValidateBootstrapCA(good) != nil || ValidateBootstrapCA("") != nil {
		t.Fatal("valid router trust mode rejected")
	}
	for _, bad := range []string{"garbage\n" + good, good + good, strings.Replace(good, "CERTIFICATE", "PRIVATE KEY", 2), makeCert(false, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)), makeCert(true, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)), strings.Repeat("A", 8193)} {
		if ValidateBootstrapCA(bad) == nil {
			t.Fatal("invalid router trust material accepted")
		}
	}
}
