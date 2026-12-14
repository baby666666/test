package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/baby666666/test/nativelink/router/internal/native"
)

var idPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type Service struct {
	mu                sync.Mutex
	store             *Store
	backend           native.Backend
	publicURL         string
	bootstrapCAPEM    string // Validated at construction; never mutated by HTTP handlers.
	lastLivenessFlush time.Time
	limiterMu         sync.Mutex
	attempts          map[string][]time.Time
}

type Envelope struct {
	SchemaVersion       int             `json:"schema_version"`
	DeviceID            string          `json:"device_id"`
	DisplayName         string          `json:"display_name"`
	Mode                string          `json:"mode"`
	Revision            string          `json:"revision"`
	RefreshAfterSeconds int             `json:"refresh_after_seconds"`
	Config              json.RawMessage `json:"config"`
}

func ValidatePublicURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("api_url must be an HTTPS origin without credentials, path, query or fragment")
	}
	return nil
}

func NewService(store *Store, backend native.Backend, publicURL string, bootstrapCA ...string) (*Service, error) {
	if err := ValidatePublicURL(publicURL); err != nil {
		return nil, err
	}
	if store == nil || backend == nil {
		return nil, errors.New("store and backend are required")
	}
	if len(bootstrapCA) > 1 {
		return nil, errors.New("at most one public bootstrap CA is supported")
	}
	ca := ""
	if len(bootstrapCA) == 1 {
		ca = bootstrapCA[0]
	}
	if ca != "" {
		block, rest := pem.Decode([]byte(ca))
		if len(ca) > 8192 || !strings.HasPrefix(strings.TrimSpace(ca), "-----BEGIN CERTIFICATE-----") || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("bootstrap CA must contain exactly one bounded public PEM certificate")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		now := time.Now()
		if err != nil || !certificate.IsCA || !certificate.BasicConstraintsValid || now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) {
			return nil, errors.New("bootstrap CA is invalid or expired")
		}
		ca = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))
	}
	s := &Service{store: store, backend: backend, publicURL: strings.TrimRight(publicURL, "/"), bootstrapCAPEM: ca, lastLivenessFlush: time.Now(), attempts: map[string][]time.Time{}}
	return s, nil
}

// Checkpoint is only for a synchronous Backend callback while Service.mu is held.
func (s *Service) Checkpoint(d *native.Device) error {
	if s.store.State.Devices[d.ID] != d {
		return errors.New("unknown provisioning checkpoint")
	}
	return s.store.Save()
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
func equalHash(a, b string) bool {
	return len(a) == 64 && len(b) == 64 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func randomSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func validSecret(v string) bool {
	b, err := base64.RawURLEncoding.DecodeString(v)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == v
}
func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func problem(w http.ResponseWriter, status int, code string) {
	respond(w, status, map[string]string{"error": code})
}
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		problem(w, 415, "json_required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		problem(w, 400, "invalid_request")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		problem(w, 400, "invalid_request")
		return false
	}
	return true
}
func envelope(d *native.Device) Envelope {
	return Envelope{1, d.ID, d.Name, d.Mode, d.Revision, 30, d.Config}
}

func (s *Service) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("GET /v1/config", s.config)
	mux.HandleFunc("POST /v1/ack", s.ack)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, map[string]string{"service": "nativelink", "status": "running"})
	})
	return mux
}

// The admin handler must be served on the private Unix socket, never the TLS listener.
func (s *Service) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/devices", s.listDevices)
	mux.HandleFunc("POST /admin/invites", s.invite)
	mux.HandleFunc("POST /admin/invites/release", s.releaseInvite)
	mux.HandleFunc("POST /admin/mode", s.mode)
	mux.HandleFunc("POST /admin/retry", s.retry)
	mux.HandleFunc("POST /admin/revoke", s.revoke)
	return mux
}

func (s *Service) allowEnrollment(addr string) bool {
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		ip = addr
	}
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	s.limiterMu.Lock()
	defer s.limiterMu.Unlock()
	if len(s.attempts) > 2048 {
		for key, times := range s.attempts {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(s.attempts, key)
			}
		}
		if len(s.attempts) > 2048 {
			return false
		}
	}
	old := s.attempts[ip]
	kept := old[:0]
	for _, t := range old {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= 20 {
		s.attempts[ip] = kept
		return false
	}
	s.attempts[ip] = append(kept, now)
	return true
}

func (s *Service) enroll(w http.ResponseWriter, r *http.Request) {
	if !s.allowEnrollment(r.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		problem(w, 429, "retry_later")
		return
	}
	var req struct {
		Invite       string `json:"invite"`
		DeviceID     string `json:"device_id"`
		DeviceSecret string `json:"device_secret"`
		Name         string `json:"name"`
		Platform     string `json:"platform"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !idPattern.MatchString(req.DeviceID) || !validSecret(req.DeviceSecret) || !validSecret(req.Invite) || strings.TrimSpace(req.Name) == "" || len(req.Name) > 192 || !utf8.ValidString(req.Name) || (req.Platform != "android" && req.Platform != "ios") {
		problem(w, 400, "invalid_request")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ih, sh := digest(req.Invite), digest(req.DeviceSecret)
	d := s.store.State.Devices[req.DeviceID]
	if d != nil {
		if !equalHash(d.SecretHash, sh) || !equalHash(d.InviteHash, ih) {
			problem(w, 401, "invalid_identity")
			return
		}
		if d.Status == "revoking" || d.Status == "revoked" {
			problem(w, 410, "device_revoked")
			return
		}
		if d.Status == "ready" {
			respond(w, 200, envelope(d))
			return
		}
	} else {
		inv := s.store.State.Invites[ih]
		if inv == nil || inv.DeviceID != "" || inv.Expires <= time.Now().Unix() {
			problem(w, 401, "invalid_invitation")
			return
		}
		d = &native.Device{ID: req.DeviceID, Name: req.Name, Platform: req.Platform, SecretHash: sh, InviteHash: ih, Mode: inv.Mode, Status: "provisioning", CreatedAt: time.Now().Unix()}
		s.store.State.Devices[d.ID] = d
		inv.DeviceID = d.ID
		if err := s.store.Save(); err != nil {
			delete(s.store.State.Devices, d.ID)
			inv.DeviceID = ""
			problem(w, 503, "storage_unavailable")
			return
		}
	}
	if err := s.provision(r.Context(), d); err != nil {
		problem(w, 503, "provisioning_failed")
		return
	}
	respond(w, 200, envelope(d))
}

func (s *Service) provision(ctx context.Context, d *native.Device) error {
	d.Status = "provisioning"
	if d.Generation == ^uint64(0) {
		return errors.New("configuration generation exhausted")
	}
	d.Generation++
	d.AppliedRevision = ""
	if err := s.store.Save(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	profile, err := s.backend.Ensure(ctx, d)
	if err != nil {
		d.Status = "failed"
		_ = s.store.Save()
		return err
	}
	var object map[string]json.RawMessage
	if err = json.Unmarshal(profile, &object); err != nil || object == nil {
		d.Status = "failed"
		_ = s.store.Save()
		return errors.New("backend returned invalid profile")
	}
	d.Config = profile
	// Include the durable operation generation: returning from A to B to A
	// must not accept an old A acknowledgement as evidence of the latest apply.
	d.Revision = digest(strconv.FormatUint(d.Generation, 10) + ":" + string(profile))
	d.Status = "ready"
	if err := s.store.Save(); err != nil {
		d.Status = "failed"
		return err
	}
	return nil
}

// authenticate is called under the service mutex. No token is put in a URL.
func (s *Service) authenticate(w http.ResponseWriter, r *http.Request) *native.Device {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		problem(w, 401, "invalid_identity")
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(h, "Bearer "), ".")
	if len(parts) != 2 || !idPattern.MatchString(parts[0]) || !validSecret(parts[1]) {
		problem(w, 401, "invalid_identity")
		return nil
	}
	d := s.store.State.Devices[parts[0]]
	if d == nil || !equalHash(d.SecretHash, digest(parts[1])) {
		problem(w, 401, "invalid_identity")
		return nil
	}
	if d.Status == "revoking" || d.Status == "revoked" {
		problem(w, 410, "device_revoked")
		return nil
	}
	return d
}

func (s *Service) config(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.authenticate(w, r)
	if d == nil {
		return
	}
	if d.Status != "ready" {
		problem(w, 409, "provisioning_pending")
		return
	}
	d.LastSeen = time.Now().Unix()
	// Liveness is fresh in memory. Batch its persistence globally so hundreds
	// of phones do not rewrite every private configuration every 30 seconds.
	if time.Since(s.lastLivenessFlush) >= time.Minute {
		if err := s.store.Save(); err != nil {
			problem(w, 503, "storage_unavailable")
			return
		}
		s.lastLivenessFlush = time.Now()
	}
	respond(w, 200, envelope(d))
}
func (s *Service) ack(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Revision string `json:"revision"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.authenticate(w, r)
	if d == nil {
		return
	}
	if d.Status != "ready" || req.Revision != d.Revision {
		problem(w, 409, "revision_changed")
		return
	}
	previous := d.AppliedRevision
	d.AppliedRevision = req.Revision
	d.LastSeen = time.Now().Unix()
	if previous != req.Revision || time.Since(s.lastLivenessFlush) >= time.Minute {
		if err := s.store.Save(); err != nil {
			d.AppliedRevision = previous
			problem(w, 503, "storage_unavailable")
			return
		}
		s.lastLivenessFlush = time.Now()
	}
	respond(w, 200, map[string]bool{"acknowledged": true})
}

func (s *Service) invite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExpiresSeconds int64  `json:"expires_seconds"`
		Mode           string `json:"mode"`
		DisplayName    string `json:"display_name"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.ExpiresSeconds == 0 {
		req.ExpiresSeconds = 86400
	}
	if req.Mode == "" {
		req.Mode = "lend"
	}
	if req.DisplayName == "" {
		req.DisplayName = "NativeLink 路由器"
	}
	if req.ExpiresSeconds < 60 || req.ExpiresSeconds > 604800 || !native.ValidMode(req.Mode) || len(req.DisplayName) > 192 {
		problem(w, 400, "invalid_request")
		return
	}
	token, err := randomSecret()
	if err != nil {
		problem(w, 503, "random_unavailable")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	for k, inv := range s.store.State.Invites {
		if inv.DeviceID == "" && inv.Expires < now {
			delete(s.store.State.Invites, k)
		}
	}
	s.store.State.Invites[digest(token)] = &Invite{Expires: now + req.ExpiresSeconds, Mode: req.Mode}
	if err = s.store.Save(); err != nil {
		delete(s.store.State.Invites, digest(token))
		problem(w, 503, "storage_unavailable")
		return
	}
	document := map[string]any{"schema_version": 1, "api_url": s.publicURL, "invite": token, "display_name": req.DisplayName}
	if s.bootstrapCAPEM != "" {
		document["ca_pem"] = s.bootstrapCAPEM
	}
	respond(w, 200, document)
}

// Failed package jobs may release an unused one-time invitation. The private
// Unix admin API never revokes a device that has already enrolled with it.
func (s *Service) releaseInvite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Invite string `json:"invite"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`).MatchString(req.Invite) {
		problem(w, 400, "invalid_request")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := digest(req.Invite)
	invite := s.store.State.Invites[key]
	if invite != nil && invite.DeviceID != "" {
		respond(w, 200, map[string]bool{"released": false, "consumed": true})
		return
	}
	if invite != nil {
		delete(s.store.State.Invites, key)
		if err := s.store.Save(); err != nil {
			s.store.State.Invites[key] = invite
			problem(w, 503, "storage_unavailable")
			return
		}
	}
	respond(w, 200, map[string]bool{"released": true, "consumed": false})
}

type DeviceView struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Platform        string `json:"platform"`
	Mode            string `json:"mode"`
	Status          string `json:"status"`
	Interface       string `json:"interface"`
	LastSeen        int64  `json:"last_seen"`
	Revision        string `json:"revision"`
	AppliedRevision string `json:"applied_revision"`
	Applied         bool   `json:"applied"`
}

func view(d *native.Device) DeviceView {
	return DeviceView{d.ID, d.Name, d.Platform, d.Mode, d.Status, d.Interface, d.LastSeen, d.Revision, d.AppliedRevision, d.Status == "ready" && d.Revision != "" && d.Revision == d.AppliedRevision}
}
func (s *Service) listDevices(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]DeviceView, 0, len(s.store.State.Devices))
	for _, d := range s.store.State.Devices {
		result = append(result, view(d))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	respond(w, 200, result)
}
func (s *Service) mode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
		Mode     string `json:"mode"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !native.ValidMode(req.Mode) {
		problem(w, 400, "invalid_mode")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.store.State.Devices[req.DeviceID]
	if d == nil {
		problem(w, 404, "device_not_found")
		return
	}
	if d.Status == "revoking" || d.Status == "revoked" {
		problem(w, 410, "device_revoked")
		return
	}
	if d.Mode == req.Mode && d.Status == "ready" {
		respond(w, 200, view(d))
		return
	}
	d.Mode = req.Mode
	if err := s.provision(r.Context(), d); err != nil {
		problem(w, 503, "provisioning_failed")
		return
	}
	respond(w, 200, view(d))
}
func (s *Service) retry(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.store.State.Devices[req.DeviceID]
	if d == nil {
		problem(w, 404, "device_not_found")
		return
	}
	if d.Status == "revoked" {
		respond(w, 200, view(d))
		return
	}
	var err error
	if d.Status == "revoking" {
		err = s.remove(r.Context(), d)
	} else {
		err = s.provision(r.Context(), d)
	}
	if err != nil {
		problem(w, 503, "operation_pending")
		return
	}
	respond(w, 200, view(d))
}
func (s *Service) remove(ctx context.Context, d *native.Device) error {
	d.Status = "revoking"
	d.Config = nil
	if err := s.store.Save(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if err := s.backend.Revoke(ctx, d); err != nil {
		return err
	}
	d.Status = "revoked"
	if err := s.store.Save(); err != nil {
		d.Status = "revoking"
		return err
	}
	return nil
}
func (s *Service) revoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.store.State.Devices[req.DeviceID]
	if d == nil {
		problem(w, 404, "device_not_found")
		return
	}
	if d.Status != "revoked" {
		if err := s.remove(r.Context(), d); err != nil {
			problem(w, 503, "revocation_pending")
			return
		}
	}
	respond(w, 200, view(d))
}
