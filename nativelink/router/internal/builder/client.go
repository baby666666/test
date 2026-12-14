package builder

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

type Client struct {
	config Config
	http   *http.Client
	target string
}

type StartInput struct {
	RequestID string `json:"request_id"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
}

type Download struct {
	URL       string `json:"url"`
	ExpiresAt int64  `json:"expires_at"`
}

func New(c Config) (*Client, error) {
	return NewTarget(c, "router")
}

func NewTarget(c Config, target string) (*Client, error) {
	if !ValidTarget(target) {
		return nil, errors.New("build target must be router, android or ios")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
			return nil, errors.New("cannot load builder CA certificates")
		}
		tlsConfig.RootCAs = pool
	}
	transport := &http.Transport{
		DialContext:     (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 30 * time.Second,
		MaxConnsPerHost: 2, MaxIdleConnsPerHost: 1, MaxResponseHeaderBytes: 16384,
	}
	return &Client{config: c, target: target, http: &http.Client{Transport: transport, Timeout: 45 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("builder redirects are refused") },
	}}, nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) call(ctx context.Context, method, path string, data any) (json.RawMessage, error) {
	var body io.Reader
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, c.config.URL+path, body)
	if err != nil {
		return nil, errors.New("invalid builder request")
	}
	r.Header.Set("Authorization", "Bearer "+c.config.Token)
	r.Header.Set("Accept", "application/json")
	if data != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(r)
	if err != nil {
		// Do not print arbitrary transport error content or request credentials.
		return nil, errors.New("cannot contact build service; check its address, certificate and network")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		return nil, errors.New("build service response is too large or incomplete")
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, fmt.Errorf("build service returned HTTP %d", res.StatusCode)
	}
	if !json.Valid(b) {
		return nil, errors.New("build service did not return valid JSON")
	}
	return json.RawMessage(b), nil
}

func (c *Client) Jobs(ctx context.Context) (json.RawMessage, error) {
	return c.call(ctx, "GET", "/v1/builds", nil)
}

func (c *Client) Start(ctx context.Context, input StartInput) (json.RawMessage, error) {
	if !jobPattern.MatchString(input.RequestID) || input.Kind != c.target || !labelPattern.MatchString(input.Label) {
		return nil, errors.New("invalid build request_id, kind or label")
	}
	if input.Kind != "router" {
		return c.StartMobile(ctx, input, "generic", nil, 0)
	}
	return c.call(ctx, "POST", "/v1/builds", input)
}

func (c *Client) Status(ctx context.Context, id string) (json.RawMessage, error) {
	if !jobPattern.MatchString(id) {
		return nil, errors.New("invalid build job ID")
	}
	return c.call(ctx, "GET", "/v1/builds/"+id, nil)
}

func (c *Client) Log(ctx context.Context, id string, offset int64) (json.RawMessage, error) {
	if !jobPattern.MatchString(id) || offset < 0 {
		return nil, errors.New("invalid build job ID or log offset")
	}
	return c.call(ctx, "GET", "/v1/builds/"+id+"/log?offset="+strconv.FormatInt(offset, 10), nil)
}

var ticketPattern = regexp.MustCompile(`^/downloads/[A-Za-z0-9_-]{43}$`)

func (c *Client) Download(ctx context.Context, id, artifact string) (Download, error) {
	if !jobPattern.MatchString(id) || !artifactPattern.MatchString(artifact) || artifact == "." || artifact == ".." {
		return Download{}, errors.New("invalid job ID or artifact name")
	}
	b, err := c.call(ctx, "POST", "/v1/builds/"+id+"/download", map[string]string{"artifact": artifact})
	if err != nil {
		return Download{}, err
	}
	var result struct {
		Path      string `json:"download_path"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err = Decode(bytes.NewReader(b), &result); err != nil {
		return Download{}, err
	}
	now := time.Now().Unix()
	if !ticketPattern.MatchString(result.Path) || result.ExpiresAt <= now || result.ExpiresAt > now+900 {
		return Download{}, errors.New("build service returned an invalid download ticket")
	}
	return Download{URL: c.config.URL + result.Path, ExpiresAt: result.ExpiresAt}, nil
}
