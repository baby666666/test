// Package builder is the router-side client for the fixed NativeRouting build
// service. It is deliberately independent of the public phone control service.
package builder

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const DefaultConfig = "/etc/mnt/ikuai/nativelink/builder.json"
const RecipeID = "nativelink-router-v1"
const MaxJSON = 64 << 10

// Each platform is paired independently. The existing router configuration and
// recipe are unchanged; a phone build never reuses its credential implicitly.
func ValidTarget(target string) bool {
	return target == "router" || target == "android" || target == "ios"
}

func RecipeFor(target string) string {
	if target == "router" {
		return RecipeID
	}
	if target == "android" || target == "ios" {
		return "nativelink-" + target + "-v1"
	}
	return ""
}

func DefaultConfigFor(target string) (string, error) {
	if !ValidTarget(target) {
		return "", errors.New("build target must be router, android or ios")
	}
	if target == "router" {
		return DefaultConfig, nil
	}
	return filepath.Join(filepath.Dir(DefaultConfig), "builder-"+target+".json"), nil
}

var tokenPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var jobPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)
var labelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)
var artifactPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,179}$`)

type Config struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	CAPEM string `json:"ca_pem,omitempty"`
}

type ConfigInput struct {
	URL   string  `json:"url"`
	Token *string `json:"token,omitempty"`
	CAPEM *string `json:"ca_pem,omitempty"`
}

type PublicConfig struct {
	Configured       bool   `json:"configured"`
	URL              string `json:"url"`
	TokenConfigured  bool   `json:"token_configured"`
	CAConfigured     bool   `json:"ca_configured"`
	RecipeID         string `json:"recipe_id"`
	Kind             string `json:"kind,omitempty"`
	BindingAvailable bool   `json:"binding_available"`
}

func Decode(r io.Reader, v any) error {
	b, err := io.ReadAll(io.LimitReader(r, MaxJSON+1))
	if err != nil || len(b) > MaxJSON {
		return errors.New("build request is too large or unreadable")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errors.New("invalid build JSON request")
	}
	var extra any
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("build request must contain exactly one JSON value")
	}
	return nil
}

func NormalizeURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || raw != strings.TrimSpace(raw) || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("builder URL must be an HTTPS origin without path, credentials, query or fragment")
	}
	if strings.ContainsAny(u.Hostname(), "%\\ \t\r\n") {
		return "", errors.New("invalid builder hostname")
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return "", errors.New("invalid builder port")
		}
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = ""
	return u.String(), nil
}

func validateCA(value string) error {
	if len(value) > 32768 {
		return errors.New("builder CA bundle is too large")
	}
	if value == "" {
		return nil
	}
	rest := []byte(value)
	count := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return errors.New("builder CA bundle must contain certificates only")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return errors.New("invalid builder CA certificate")
		}
		count++
		if count > 8 {
			return errors.New("too many builder CA certificates")
		}
		rest = tail
	}
	if count == 0 {
		return errors.New("builder CA bundle is empty")
	}
	return nil
}

func (c Config) Validate() error {
	u, err := NormalizeURL(c.URL)
	if err != nil || u != c.URL {
		return errors.New("invalid saved builder URL")
	}
	if !tokenPattern.MatchString(c.Token) {
		return errors.New("builder token must contain 64 lowercase hexadecimal characters")
	}
	return validateCA(c.CAPEM)
}

func Load(path string) (Config, error) {
	var c Config
	info, err := os.Lstat(path)
	if err != nil {
		return c, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return c, errors.New("builder settings must be a private regular file (0600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	if err = Decode(f, &c); err != nil {
		return Config{}, err
	}
	return c, c.Validate()
}

func Public(c Config) PublicConfig {
	return PublicConfig{Configured: c.URL != "", URL: c.URL, TokenConfigured: c.Token != "", CAConfigured: c.CAPEM != "", RecipeID: RecipeID}
}

func Inspect(path string) (PublicConfig, error) {
	c, err := Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return Public(Config{}), nil
	}
	if err != nil {
		return PublicConfig{}, err
	}
	return Public(c), nil
}

func Configure(path string, input ConfigInput) (PublicConfig, error) {
	if !filepath.IsAbs(path) {
		return PublicConfig{}, errors.New("builder settings path must be absolute")
	}
	origin, err := NormalizeURL(input.URL)
	if err != nil {
		return PublicConfig{}, err
	}
	parent := filepath.Dir(path)
	if err = os.MkdirAll(parent, 0700); err != nil {
		return PublicConfig{}, err
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return PublicConfig{}, err
	}
	owner, ok := parentInfo.Sys().(*syscall.Stat_t)
	if !parentInfo.IsDir() || parentInfo.Mode().Perm()&0077 != 0 || !ok || int(owner.Uid) != os.Geteuid() {
		return PublicConfig{}, errors.New("builder settings directory must be owned by this service and mode 0700")
	}
	lockFD, err := syscall.Open(path+".lock", syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return PublicConfig{}, err
	}
	lock := os.NewFile(uintptr(lockFD), path+".lock")
	defer lock.Close()
	lockInfo, err := lock.Stat()
	if err != nil {
		return PublicConfig{}, err
	}
	lockOwner, ok := lockInfo.Sys().(*syscall.Stat_t)
	if !lockInfo.Mode().IsRegular() || lockInfo.Mode().Perm()&0077 != 0 || !ok || int(lockOwner.Uid) != os.Geteuid() {
		return PublicConfig{}, errors.New("builder settings lock must be a private regular file")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return PublicConfig{}, errors.New("builder settings are being changed; retry")
	}
	previous, err := Load(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return PublicConfig{}, err
	}
	c := Config{URL: origin}
	if previous.URL == origin {
		c.Token, c.CAPEM = previous.Token, previous.CAPEM
	}
	if input.Token != nil && *input.Token != "" {
		c.Token = *input.Token
	}
	if input.CAPEM != nil {
		c.CAPEM = *input.CAPEM
	}
	if err = c.Validate(); err != nil {
		return PublicConfig{}, err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return PublicConfig{}, err
	}
	f, err := os.CreateTemp(parent, ".builder-*.tmp")
	if err != nil {
		return PublicConfig{}, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(b, '\n')); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return PublicConfig{}, err
	}
	if closeErr != nil {
		return PublicConfig{}, closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return PublicConfig{}, err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return PublicConfig{}, err
	}
	defer dir.Close()
	if err = dir.Sync(); err != nil {
		return PublicConfig{}, err
	}
	return Public(c), nil
}
