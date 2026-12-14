package builder

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Bootstrap is private per-device activation material. It is only sent to the
// paired platform worker, never returned by the router management API.
type Bootstrap struct {
	SchemaVersion int    `json:"schema_version"`
	APIURL        string `json:"api_url"`
	Invite        string `json:"invite"`
	DisplayName   string `json:"display_name"`
	CAPEM         string `json:"ca_pem,omitempty"`
}

var invitePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`)

func (b Bootstrap) Validate() error {
	u, err := NormalizeURL(b.APIURL)
	if b.SchemaVersion != 1 || err != nil || u != b.APIURL || !invitePattern.MatchString(b.Invite) || len(b.DisplayName) == 0 || len(b.DisplayName) > 192 || strings.ContainsAny(b.DisplayName, "\x00\r\n") {
		return errors.New("local router did not return a valid activation document")
	}
	return ValidateBootstrapCA(b.CAPEM)
}

// The optional anchor is one public CA certificate. It is scoped to this
// router's HTTPS origin by both mobile clients; it never disables host checks.
func ValidateBootstrapCA(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 8192 || !strings.HasPrefix(strings.TrimSpace(value), "-----BEGIN CERTIFICATE-----") {
		return errors.New("router activation CA must be one bounded PEM certificate")
	}
	block, rest := pem.Decode([]byte(value))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("router activation requires one PEM CA certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !certificate.IsCA || !certificate.BasicConstraintsValid || time.Now().Before(certificate.NotBefore) || time.Now().After(certificate.NotAfter) {
		return errors.New("router activation CA is invalid or expired")
	}
	return nil
}

func ValidateMobileRequest(input StartInput, activation, mode string) error {
	if !jobPattern.MatchString(input.RequestID) || (input.Kind != "android" && input.Kind != "ios") || !labelPattern.MatchString(input.Label) {
		return errors.New("invalid mobile build request")
	}
	if activation == "generic" && mode == "" {
		return nil
	}
	if activation == "router" && (mode == "access" || mode == "lend" || mode == "both") {
		return nil
	}
	return errors.New("choose generic activation, or router activation with access, lend or both mode")
}

func (c *Client) StartMobile(ctx context.Context, input StartInput, activation string, bootstrap *Bootstrap, expires int64) (json.RawMessage, error) {
	if input.Kind != c.target || (input.Kind != "android" && input.Kind != "ios") || !jobPattern.MatchString(input.RequestID) || !labelPattern.MatchString(input.Label) {
		return nil, errors.New("mobile request does not match its paired build target")
	}
	payload := struct {
		StartInput
		Activation string     `json:"activation"`
		Bootstrap  *Bootstrap `json:"bootstrap,omitempty"`
		Expires    int64      `json:"activation_expires_at,omitempty"`
	}{StartInput: input, Activation: activation, Bootstrap: bootstrap, Expires: expires}
	switch activation {
	case "generic":
		if bootstrap != nil || expires != 0 {
			return nil, errors.New("generic package must not contain router activation material")
		}
	case "router":
		if bootstrap == nil || bootstrap.Validate() != nil || expires <= time.Now().Unix() || expires > time.Now().Add(7*24*time.Hour).Unix() {
			return nil, errors.New("bound package requires a current one-device router invitation")
		}
	default:
		return nil, errors.New("invalid mobile activation choice")
	}
	return c.call(ctx, "POST", "/v1/builds", payload)
}
