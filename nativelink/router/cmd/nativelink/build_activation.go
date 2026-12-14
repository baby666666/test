package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/baby666666/test/nativelink/router/internal/builder"
)

// The production transport is always the local Unix socket. Tests replace this
// unexported dial function with their own loopback HTTP fixture; it is not a
// setting and no browser/worker input can select a transport or network address.
var dialLocalMobileService = func(ctx context.Context, socket string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
}

func mobileServiceSettings(path string) (settings, error) {
	value := settings{AdminSocket: defaultSocket}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > builder.MaxJSON {
		return value, errors.New("configure and start the local phone service before building a bound package")
	}
	f, err := os.Open(path)
	if err != nil {
		return value, errors.New("local phone service settings are unavailable")
	}
	defer f.Close()
	if err = builder.Decode(f, &value); err != nil {
		return value, errors.New("local phone service settings are invalid")
	}
	origin, err := builder.NormalizeURL(value.APIURL)
	if err != nil || origin != value.APIURL || !filepath.IsAbs(value.AdminSocket) {
		return value, errors.New("local phone service needs a valid public HTTPS address and private socket")
	}
	if value.BootstrapCAFile != "" && !filepath.IsAbs(value.BootstrapCAFile) {
		return value, errors.New("router bootstrap CA must be an absolute local certificate path")
	}
	return value, nil
}

func mobileAdminCall(value settings, method, path string, input any) ([]byte, error) {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialLocalMobileService(ctx, value.AdminSocket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("local redirects are refused") }}
	req, err := http.NewRequest(method, "http://unix"+path, body)
	if err != nil {
		return nil, errors.New("invalid fixed local activation request")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("local phone service is not running; use a generic package or start it first")
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, builder.MaxJSON+1))
	if err != nil || len(data) > builder.MaxJSON || res.StatusCode != http.StatusOK || !json.Valid(data) {
		return nil, errors.New("local phone service did not confirm activation")
	}
	return data, nil
}

func mobileBindingAvailable(path string) bool {
	value, err := mobileServiceSettings(path)
	if err != nil {
		return false
	}
	if _, err = mobileBootstrapCA(value); err != nil {
		return false
	}
	_, err = mobileAdminCall(value, "GET", "/admin/devices", nil)
	return err == nil
}

func createMobileBootstrap(path, mode string) (builder.Bootstrap, error) {
	var bootstrap builder.Bootstrap
	value, err := mobileServiceSettings(path)
	if err != nil {
		return bootstrap, err
	}
	ca, err := mobileBootstrapCA(value)
	if err != nil {
		return bootstrap, err
	}
	data, err := mobileAdminCall(value, "POST", "/admin/invites", map[string]any{
		"mode": mode, "expires_seconds": 86400, "display_name": "NativeLink 路由器",
	})
	if err != nil {
		return bootstrap, err
	}
	if err = builder.Decode(bytes.NewReader(data), &bootstrap); err != nil {
		return builder.Bootstrap{}, errors.New("local phone service returned invalid activation data")
	}
	if bootstrap.APIURL != value.APIURL || bootstrap.Validate() != nil {
		return builder.Bootstrap{}, errors.New("activation document does not match this router")
	}
	bootstrap.CAPEM = ca
	return bootstrap, nil
}

func mobileBootstrapCA(value settings) (string, error) {
	if value.BootstrapCAFile == "" {
		return "", nil
	}
	if err := checkSetupPath(value.BootstrapCAFile); err != nil {
		return "", errors.New("router bootstrap CA path must be absolute and contain no links")
	}
	f, err := os.OpenFile(value.BootstrapCAFile, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", errors.New("router bootstrap CA is unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
		return "", errors.New("router bootstrap CA is unavailable")
	}
	ca, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(ca) > 8192 || builder.ValidateBootstrapCA(string(ca)) != nil {
		return "", errors.New("router bootstrap CA is invalid")
	}
	return string(ca), nil
}

func cleanupFailedMobileJobs(raw json.RawMessage, list bool, configPath, workerURL, target, settingsPath string) json.RawMessage {
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil {
		return raw
	}
	var rows []map[string]json.RawMessage
	if list {
		if json.Unmarshal(value["jobs"], &rows) != nil || len(rows) > 100 {
			return raw
		}
	} else {
		var row map[string]json.RawMessage
		if json.Unmarshal(value["job"], &row) != nil {
			return raw
		}
		rows = append(rows, row)
	}
	cleanupCalls := 0
	for _, row := range rows {
		data, _ := json.Marshal(row)
		var job struct {
			builder.StartInput
			State      string `json:"state"`
			Activation string `json:"activation"`
		}
		if json.Unmarshal(data, &job) != nil || job.Kind != target || job.Activation != "router" || (job.State != "failed" && job.State != "interrupted") {
			continue
		}
		state, err := builder.ReleaseCachedBootstrap(configPath, workerURL, job.StartInput, func(bootstrap builder.Bootstrap) (string, error) {
			if cleanupCalls >= 1 {
				return "pending", errors.New("additional failed invites will be checked on the next refresh")
			}
			cleanupCalls++
			service, err := mobileServiceSettings(settingsPath)
			if err != nil || service.APIURL != bootstrap.APIURL {
				return "pending", errors.New("original local router is not available for invitation cleanup")
			}
			response, err := mobileAdminCall(service, "POST", "/admin/invites/release", map[string]string{"invite": bootstrap.Invite})
			if err != nil {
				return "pending", err
			}
			var result struct {
				Released bool `json:"released"`
				Consumed bool `json:"consumed"`
			}
			if builder.Decode(bytes.NewReader(response), &result) != nil {
				return "pending", errors.New("invalid local invitation cleanup response")
			}
			if result.Consumed && !result.Released {
				return "consumed", nil
			}
			if result.Released && !result.Consumed {
				return "released", nil
			}
			return "pending", errors.New("local invitation cleanup was not confirmed")
		})
		if err != nil {
			state = "pending"
		}
		row["activation_cleanup"], _ = json.Marshal(state)
	}
	if list {
		value["jobs"], _ = json.Marshal(rows)
	} else {
		value["job"], _ = json.Marshal(rows[0])
	}
	result, err := json.Marshal(value)
	if err != nil {
		return raw
	}
	return result
}
