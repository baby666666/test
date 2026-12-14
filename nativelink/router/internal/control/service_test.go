package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/baby666666/test/nativelink/router/internal/native"
)

type fakeBackend struct {
	calls      int
	failEnsure bool
	failRevoke bool
	allocated  map[string]bool
}

func (f *fakeBackend) Ensure(ctx context.Context, d *native.Device) (json.RawMessage, error) {
	f.calls++
	f.allocated[d.ID] = true
	d.Interface = "wg1"
	d.InterfaceID = "1"
	d.PeerID = "1"
	if f.failEnsure {
		f.failEnsure = false
		return nil, errors.New("simulated native apply failure")
	}
	return json.RawMessage(fmt.Sprintf(`{"log":{"level":"warn"},"mode":"%s","private_key":"fixture-client-secret"}`, d.Mode)), nil
}
func (f *fakeBackend) Revoke(ctx context.Context, d *native.Device) error {
	if f.failRevoke {
		return errors.New("simulated removal failure")
	}
	delete(f.allocated, d.ID)
	return nil
}
func fixture(t *testing.T) (*Service, *fakeBackend) {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{allocated: map[string]bool{}}
	s, err := NewService(st, b, "https://router.example:19443")
	if err != nil {
		t.Fatal(err)
	}
	return s, b
}
func request(h http.Handler, method, path string, v any, auth string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(v)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	if auth != "" {
		r.Header.Set("Authorization", "Bearer "+auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func invitation(t *testing.T, s *Service) string {
	t.Helper()
	r := request(s.AdminHandler(), "POST", "/admin/invites", map[string]any{"mode": "lend"}, "")
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var b struct {
		Invite string `json:"invite"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &b)
	return b.Invite
}
func registration(t *testing.T, s *Service) (map[string]string, string) {
	t.Helper()
	secret, err := randomSecret()
	if err != nil {
		t.Fatal(err)
	}
	id := "10000000-0000-4000-8000-000000000001"
	return map[string]string{"invite": invitation(t, s), "device_id": id, "device_secret": secret, "name": "我的 iPhone", "platform": "ios"}, id + "." + secret
}
func requireCode(t *testing.T, r *httptest.ResponseRecorder, code int) {
	t.Helper()
	if r.Code != code {
		t.Fatalf("HTTP %d, want %d: %s", r.Code, code, r.Body.String())
	}
}

func TestEnrollmentRetryDoesNotDuplicateInterface(t *testing.T) {
	s, b := fixture(t)
	req, auth := registration(t, s)
	pub := s.PublicHandler()
	first := request(pub, "POST", "/v1/enroll", req, "")
	requireCode(t, first, 200)
	retry := request(pub, "POST", "/v1/enroll", req, "")
	requireCode(t, retry, 200)
	if first.Body.String() != retry.Body.String() || b.calls != 1 || len(b.allocated) != 1 {
		t.Fatal("duplicate provisioning or identity changed")
	}
	for _, sensitive := range []string{req["invite"], req["device_secret"], "secret_hash", "interface_public_key"} {
		if strings.Contains(first.Body.String(), sensitive) {
			t.Fatal("identity leaked in config envelope")
		}
	}
	requireCode(t, request(pub, "GET", "/v1/config", nil, auth), 200)
	state, err := OpenStore(s.store.Path)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.State.Devices) != 1 {
		t.Fatal("state lost")
	}
	info, err := os.Stat(s.store.Path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("state permissions")
	}
}

func TestConsumedInvitationAndWrongDeviceSecretRejected(t *testing.T) {
	s, _ := fixture(t)
	req, auth := registration(t, s)
	pub := s.PublicHandler()
	requireCode(t, request(pub, "POST", "/v1/enroll", req, ""), 200)
	req["device_id"] = "10000000-0000-4000-8000-000000000002"
	requireCode(t, request(pub, "POST", "/v1/enroll", req, ""), 401)
	requireCode(t, request(pub, "GET", "/v1/config", nil, req["device_id"]+"."+req["device_secret"]), 401)
	other, _ := randomSecret()
	id := strings.Split(auth, ".")[0]
	requireCode(t, request(pub, "GET", "/v1/config", nil, id+"."+other), 401)
	req["device_id"] = id
	req["device_secret"] = other
	requireCode(t, request(pub, "POST", "/v1/enroll", req, ""), 401)
}

func TestParallelRegistrationAndLostResponseRecovery(t *testing.T) {
	s, b := fixture(t)
	req, _ := registration(t, s)
	pub := s.PublicHandler()
	var wg sync.WaitGroup
	codes := make(chan int, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- request(pub, "POST", "/v1/enroll", req, "").Code }()
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != 200 {
			t.Fatalf("parallel register: %d", code)
		}
	}
	if b.calls != 1 || len(b.allocated) != 1 {
		t.Fatal("concurrent duplicate interfaces")
	}
}

func TestInterruptedProvisionCanBeRetriedAfterServiceRestart(t *testing.T) {
	s, b := fixture(t)
	req, _ := registration(t, s)
	b.failEnsure = true
	requireCode(t, request(s.PublicHandler(), "POST", "/v1/enroll", req, ""), 503)
	st, err := OpenStore(s.store.Path)
	if err != nil {
		t.Fatal(err)
	}
	if st.State.Devices[req["device_id"]].Status != "failed" {
		t.Fatal("failure not checkpointed")
	}
	s2, err := NewService(st, b, "https://router.example:19443")
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, request(s2.PublicHandler(), "POST", "/v1/enroll", req, ""), 200)
	if b.calls != 2 || len(b.allocated) != 1 {
		t.Fatal("recovery did not reuse device")
	}
}

func TestModeDeliveryNeedsActualAcknowledgement(t *testing.T) {
	s, _ := fixture(t)
	req, auth := registration(t, s)
	pub, adm := s.PublicHandler(), s.AdminHandler()
	r := request(pub, "POST", "/v1/enroll", req, "")
	requireCode(t, r, 200)
	var first Envelope
	_ = json.Unmarshal(r.Body.Bytes(), &first)
	requireCode(t, request(pub, "POST", "/v1/ack", map[string]string{"revision": first.Revision}, auth), 200)
	r = request(adm, "POST", "/admin/mode", map[string]string{"device_id": req["device_id"], "mode": "access"}, "")
	requireCode(t, r, 200)
	var status DeviceView
	_ = json.Unmarshal(r.Body.Bytes(), &status)
	if status.Applied || status.Revision == first.Revision {
		t.Fatal("unapplied mode reported as applied")
	}
	requireCode(t, request(pub, "POST", "/v1/ack", map[string]string{"revision": first.Revision}, auth), 409)
	r = request(pub, "GET", "/v1/config", nil, auth)
	requireCode(t, r, 200)
	var current Envelope
	_ = json.Unmarshal(r.Body.Bytes(), &current)
	if current.Mode != "access" {
		t.Fatal("new mode not delivered")
	}
	requireCode(t, request(pub, "POST", "/v1/ack", map[string]string{"revision": current.Revision}, auth), 200)
	r = request(adm, "GET", "/admin/devices", nil, "")
	var list []DeviceView
	_ = json.Unmarshal(r.Body.Bytes(), &list)
	if len(list) != 1 || !list[0].Applied {
		t.Fatal("applied acknowledgement missing")
	}
	if strings.Contains(r.Body.String(), "fixture-client-secret") || strings.Contains(r.Body.String(), req["device_secret"]) {
		t.Fatal("private config leaked into admin list")
	}
}

func TestRevocationInvalidatesTokenEvenWhenNativeRemovalFails(t *testing.T) {
	s, b := fixture(t)
	req, auth := registration(t, s)
	pub, adm := s.PublicHandler(), s.AdminHandler()
	requireCode(t, request(pub, "POST", "/v1/enroll", req, ""), 200)
	b.failRevoke = true
	requireCode(t, request(adm, "POST", "/admin/revoke", map[string]string{"device_id": req["device_id"]}, ""), 503)
	requireCode(t, request(pub, "GET", "/v1/config", nil, auth), 410)
	requireCode(t, request(pub, "POST", "/v1/enroll", req, ""), 410)
	if s.store.State.Devices[req["device_id"]].Status != "revoking" {
		t.Fatal("failed removal incorrectly finalized")
	}
	b.failRevoke = false
	requireCode(t, request(adm, "POST", "/admin/retry", map[string]string{"device_id": req["device_id"]}, ""), 200)
	if len(b.allocated) != 0 || s.store.State.Devices[req["device_id"]].Status != "revoked" {
		t.Fatal("revoke retry failed")
	}
}

func TestModeABARequiresNewAcknowledgement(t *testing.T) {
	s, _ := fixture(t)
	req, auth := registration(t, s)
	pub, adm := s.PublicHandler(), s.AdminHandler()
	r := request(pub, "POST", "/v1/enroll", req, "")
	requireCode(t, r, 200)
	var initial Envelope
	_ = json.Unmarshal(r.Body.Bytes(), &initial)
	requireCode(t, request(pub, "POST", "/v1/ack", map[string]string{"revision": initial.Revision}, auth), 200)
	for _, mode := range []string{"access", "lend"} {
		r = request(adm, "POST", "/admin/mode", map[string]string{"device_id": req["device_id"], "mode": mode}, "")
		requireCode(t, r, 200)
	}
	var latest DeviceView
	_ = json.Unmarshal(r.Body.Bytes(), &latest)
	if latest.Applied || latest.Revision == initial.Revision || latest.Mode != "lend" {
		t.Fatal("old A confirmation was reused after A-to-B-to-A")
	}
	requireCode(t, request(pub, "POST", "/v1/ack", map[string]string{"revision": initial.Revision}, auth), 409)
	requireCode(t, request(pub, "POST", "/v1/ack", map[string]string{"revision": latest.Revision}, auth), 200)
}

func TestPublicServerDoesNotExposeAdministration(t *testing.T) {
	s, _ := fixture(t)
	for _, path := range []string{"/admin/devices", "/admin/invites", "/admin/mode", "/admin/revoke"} {
		requireCode(t, request(s.PublicHandler(), "GET", path, nil, ""), 404)
	}
}

func TestInvitationExpiryAndInputLimits(t *testing.T) {
	s, _ := fixture(t)
	req, _ := registration(t, s)
	s.store.State.Invites[digest(req["invite"])].Expires = 1
	requireCode(t, request(s.PublicHandler(), "POST", "/v1/enroll", req, ""), 401)
	req["name"] = strings.Repeat("x", 20000)
	requireCode(t, request(s.PublicHandler(), "POST", "/v1/enroll", req, ""), 400)
	if err := ValidatePublicURL("http://router.example"); err == nil {
		t.Fatal("cleartext permitted")
	}
	if err := ValidatePublicURL("https://user:pass@router.example/token?secret=x"); err == nil {
		t.Fatal("credential URL permitted")
	}
}
