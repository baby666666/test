package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setupFixture(t *testing.T) (string, setupInput, time.Time) {
	t.Helper()
	return filepath.Join(t.TempDir(), "private", "settings.json"),
		setupInput{APIURL: "https://192.0.2.45:19443", EndpointIPv4: "192.0.2.45"},
		time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
}

func TestSetupCreatesPrivateIdentityAndIdempotentRetry(t *testing.T) {
	path, input, now := setupFixture(t)
	before, err := readSetup(path)
	if err != nil || before.Configured {
		t.Fatal("new setup unexpectedly configured", err)
	}
	view, err := configureSetup(path, input, now)
	if err != nil || !view.Configured || !view.PrivateCA || view.ListenPort != 19443 {
		t.Fatal(view, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg settings
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, cfg.CertFile, cfg.KeyFile, cfg.BootstrapCAFile, filepath.Join(filepath.Dir(cfg.CertFile), "ca.key")} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("private file mode failed: %s, %v", filepath.Base(file), err)
		}
	}
	if _, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile); err != nil {
		t.Fatal(err)
	}
	if _, err = configureSetup(path, input, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(data, after) {
		t.Fatal("a repeated request changed the router identity")
	}
	public, _ := json.Marshal(view)
	if bytes.Contains(public, []byte("PRIVATE")) || bytes.Contains(public, []byte("tls-nativelink")) || bytes.Contains(public, []byte("state.json")) {
		t.Fatal("private state leaked in setup response")
	}
}

func TestSetupCertificatesVerifyHostAndRejectDifferentHost(t *testing.T) {
	for _, host := range []string{"192.0.2.45", "router.example"} {
		t.Run(host, func(t *testing.T) {
			_, _, now := setupFixture(t)
			values, err := makeSetupCertificates(host, now)
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(values["server.crt"])
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(values["ca.crt"]) {
				t.Fatal("missing private CA")
			}
			if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, CurrentTime: now}); err != nil {
				t.Fatal(err)
			}
			if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "different.example", CurrentTime: now}); err == nil {
				t.Fatal("incorrect host was trusted")
			}
			if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, CurrentTime: now.AddDate(2, 0, 0)}); err == nil {
				t.Fatal("expired leaf certificate was trusted")
			}
		})
	}
}

func TestSetupDoesNotReplaceExistingIdentity(t *testing.T) {
	path, input, now := setupFixture(t)
	if _, err := configureSetup(path, input, now); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	input.APIURL = "https://other.example:19443"
	if _, err := configureSetup(path, input, now); err == nil {
		t.Fatal("changed existing identity")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("existing settings were modified")
	}
}

func TestSetupRejectsInvalidInputBeforeWriting(t *testing.T) {
	cases := []setupInput{
		{APIURL: "http://192.0.2.45", EndpointIPv4: "192.0.2.45"},
		{APIURL: "https://u:p@router.example", EndpointIPv4: "192.0.2.45"},
		{APIURL: "https://router.example/path", EndpointIPv4: "192.0.2.45"},
		{APIURL: "https://router.example", EndpointIPv4: "0.0.0.0"},
		{APIURL: "https://router.example", EndpointIPv4: "127.0.0.1"},
		{APIURL: "https://router.example", EndpointIPv4: "::1"},
	}
	for i, input := range cases {
		path, _, now := setupFixture(t)
		if _, err := configureSetup(path, input, now); err == nil {
			t.Fatalf("accepted invalid input %d", i)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("invalid input created settings")
		}
	}
}

func TestSetupRejectsSymlinkAndPreservesOrphanedDeviceStore(t *testing.T) {
	path, input, now := setupFixture(t)
	base := filepath.Dir(path)
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := configureSetup(path, input, now); err == nil {
		t.Fatal("followed a settings symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "state.json"), []byte("{\"devices\":[]}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := configureSetup(path, input, now); err == nil {
		t.Fatal("created new identity over an existing device store")
	}
	data, _ := os.ReadFile(target)
	if string(data) != "keep" {
		t.Fatal("unrelated file changed")
	}
}

func TestSetupRejectsInvalidExistingSettings(t *testing.T) {
	path, input, now := setupFixture(t)
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := configureSetup(path, input, now); err == nil {
		t.Fatal("overwrote invalid existing settings")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "{invalid" {
		t.Fatal("existing settings changed")
	}
}
