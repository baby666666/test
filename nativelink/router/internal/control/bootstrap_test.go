package control

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func publicCAFixture(t *testing.T, ca, expired bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Hour)
	if expired {
		until = time.Now().Add(-time.Minute)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Local control unit fixture"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: until, BasicConstraintsValid: true, IsCA: ca,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestAdministratorInvitesCarryOnlyValidatedPublicCA(t *testing.T) {
	old, backend := fixture(t)
	ca := publicCAFixture(t, true, false)
	service, err := NewService(old.store, backend, "https://router.example:19443", ca)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"access", "lend", "both"} {
		response := request(service.AdminHandler(), "POST", "/admin/invites", map[string]any{"mode": mode}, "")
		requireCode(t, response, 200)
		var document map[string]any
		if json.Unmarshal(response.Body.Bytes(), &document) != nil || document["ca_pem"] != ca || len(document) != 5 {
			t.Fatal("administrator activation omitted or altered its one public CA")
		}
		if strings.Contains(response.Body.String(), "PRIVATE KEY") || strings.Contains(response.Body.String(), "server.key") {
			t.Fatal("private signing material appeared in activation")
		}
	}
	response := request(service.PublicHandler(), "POST", "/admin/invites", map[string]any{"mode": "lend"}, "")
	requireCode(t, response, 404)
	if strings.Contains(request(service.PublicHandler(), "GET", "/healthz", nil, "").Body.String(), "CERTIFICATE") {
		t.Fatal("public listener unexpectedly exposes activation material")
	}
}

func TestOldInvitesDoNotGainAnEmptyCAField(t *testing.T) {
	service, _ := fixture(t)
	response := request(service.AdminHandler(), "POST", "/admin/invites", map[string]any{"mode": "lend"}, "")
	requireCode(t, response, 200)
	var document map[string]any
	if json.Unmarshal(response.Body.Bytes(), &document) != nil || len(document) != 4 {
		t.Fatal("the public-CA deployments' activation schema changed")
	}
	if _, exists := document["ca_pem"]; exists {
		t.Fatal("a deployment without a private CA must omit ca_pem")
	}
}

func TestServiceRejectsPrivateLeafExpiredAndMultipleBootstrapCAInputs(t *testing.T) {
	old, backend := fixture(t)
	good := publicCAFixture(t, true, false)
	for _, value := range []string{publicCAFixture(t, false, false), publicCAFixture(t, true, true), good + good,
		"-----BEGIN PRIVATE KEY-----\nunit fixture\n-----END PRIVATE KEY-----\n", good + "private trailing bytes", strings.Repeat(" ", 8192) + good} {
		if service, err := NewService(old.store, backend, "https://router.example:19443", value); err == nil || service != nil {
			t.Fatal("invalid bootstrap CA was accepted")
		}
	}
	if _, err := NewService(old.store, backend, "https://router.example:19443", good, good); err == nil {
		t.Fatal("multiple bootstrap CAs were accepted")
	}
}
