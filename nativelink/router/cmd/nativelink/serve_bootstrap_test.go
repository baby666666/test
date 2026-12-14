package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServeRejectsInvalidBootstrapCABeforeCreatingStateOrListener(t *testing.T) {
	directory := t.TempDir()
	materials, err := makeSetupCertificates("127.0.0.1", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range materials {
		if err := os.WriteFile(filepath.Join(directory, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	value := settings{Listen: "127.0.0.1:19443", APIURL: "https://127.0.0.1:19443", EndpointIPv4: "192.0.2.1",
		CertFile: filepath.Join(directory, "server.crt"), KeyFile: filepath.Join(directory, "server.key"),
		BootstrapCAFile: filepath.Join(directory, "ca.key"), StateFile: filepath.Join(directory, "state.json"),
		AdminSocket: filepath.Join(directory, "admin.sock"), NativeAPI: "/usr/ikuai/function/func_api.sh"}
	data, _ := json.Marshal(value)
	config := filepath.Join(directory, "settings.json")
	if err := os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := serve([]string{"-config", config}); err == nil || !strings.Contains(err.Error(), "bootstrap CA") {
		t.Fatal("serve accepted a private key as the public bootstrap CA")
	}
	for _, name := range []string{value.StateFile, value.StateFile + ".lock", value.AdminSocket, value.AdminSocket + ".lock"} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("invalid activation trust material reached persistent/listener setup")
		}
	}
}

func TestBootstrapCAReaderRejectsRelativeLinkedAndOversizedFiles(t *testing.T) {
	directory := t.TempDir()
	if _, err := mobileBootstrapCA(settings{BootstrapCAFile: "relative.crt"}); err == nil {
		t.Fatal("relative CA path accepted")
	}
	oversized := filepath.Join(directory, "oversized.crt")
	if err := os.WriteFile(oversized, []byte(strings.Repeat("x", 8193)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := mobileBootstrapCA(settings{BootstrapCAFile: oversized}); err == nil {
		t.Fatal("oversized CA accepted")
	}
	linked := filepath.Join(directory, "linked.crt")
	if err := os.Symlink(oversized, linked); err != nil {
		t.Fatal(err)
	}
	if _, err := mobileBootstrapCA(settings{BootstrapCAFile: linked}); err == nil {
		t.Fatal("linked CA accepted")
	}
}
