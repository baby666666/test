package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/baby666666/test/nativelink/router/internal/control"
	"github.com/baby666666/test/nativelink/router/internal/native"
)

var version = "0.2.0-dev"

const defaultSocket = "/tmp/iktmp/nativelink/admin.sock"

type settings struct {
	Listen          string `json:"listen"`
	APIURL          string `json:"api_url"`
	EndpointIPv4    string `json:"wireguard_endpoint_ipv4"`
	CertFile        string `json:"tls_cert_file"`
	KeyFile         string `json:"tls_key_file"`
	StateFile       string `json:"state_file"`
	AdminSocket     string `json:"admin_socket"`
	NativeAPI       string `json:"native_api"`
	BootstrapCAFile string `json:"bootstrap_ca_file,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: nativelink serve -config FILE | admin [-socket PATH] COMMAND | build COMMAND | setup COMMAND | version")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version":
		fmt.Println("NativeLink", version)
		return
	case "serve":
		err = serve(os.Args[2:])
	case "admin":
		err = admin(os.Args[2:])
	case "build":
		err = build(os.Args[2:])
	case "setup":
		err = setup(os.Args[2:])
	default:
		err = errors.New("unknown command")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serve(args []string) error {
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := f.String("config", "/etc/mnt/ikuai/nativelink/settings.json", "settings file")
	if err := f.Parse(args); err != nil {
		return err
	}
	b, err := os.ReadFile(*configPath)
	if err != nil {
		return err
	}
	c := settings{Listen: ":19443", StateFile: "/etc/mnt/ikuai/nativelink/state.json", AdminSocket: defaultSocket, NativeAPI: "/usr/ikuai/function/func_api.sh"}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&c); err != nil {
		return err
	}
	if err = control.ValidatePublicURL(c.APIURL); err != nil {
		return err
	}
	if !filepath.IsAbs(c.StateFile) || !filepath.IsAbs(c.AdminSocket) || !filepath.IsAbs(c.NativeAPI) {
		return errors.New("state_file, admin_socket and native_api must be absolute paths")
	}
	certificate, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate: %w", err)
	}
	bootstrapCA, err := mobileBootstrapCA(c)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(c.StateFile), 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(c.StateFile+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another NativeLink service holds this state file")
	}
	store, err := control.OpenStore(c.StateFile)
	if err != nil {
		return err
	}
	adapter, err := native.NewAdapter(c.NativeAPI, c.EndpointIPv4)
	if err != nil {
		return err
	}
	service, err := control.NewService(store, adapter, c.APIURL, bootstrapCA)
	if err != nil {
		return err
	}
	adapter.OnCheckpoint = service.Checkpoint
	if err = os.MkdirAll(filepath.Dir(c.AdminSocket), 0700); err != nil {
		return err
	}
	socketLock, err := os.OpenFile(c.AdminSocket+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer socketLock.Close()
	if err = syscall.Flock(int(socketLock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another NativeLink service holds this admin socket")
	}
	if info, e := os.Lstat(c.AdminSocket); e == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("admin_socket path exists and is not a socket")
		}
		connection, dialErr := net.DialTimeout("unix", c.AdminSocket, 500*time.Millisecond)
		if dialErr == nil {
			connection.Close()
			return errors.New("admin_socket is already in use")
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) && !errors.Is(dialErr, os.ErrNotExist) {
			return errors.New("cannot establish whether the existing admin socket is stale")
		}
		if err = os.Remove(c.AdminSocket); err != nil {
			return err
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	adminListener, err := net.Listen("unix", c.AdminSocket)
	if err != nil {
		return err
	}
	defer adminListener.Close()
	defer os.Remove(c.AdminSocket)
	if err = os.Chmod(c.AdminSocket, 0600); err != nil {
		return err
	}
	publicListener, err := tls.Listen("tcp", c.Listen, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
	if err != nil {
		return err
	}
	defer publicListener.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	makeServer := func(h http.Handler) *http.Server {
		return &http.Server{Handler: h, BaseContext: func(net.Listener) context.Context { return ctx }, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 75 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192}
	}
	pub, adm := makeServer(service.PublicHandler()), makeServer(service.AdminHandler())
	errs := make(chan error, 2)
	go func() { errs <- pub.Serve(publicListener) }()
	go func() { errs <- adm.Serve(adminListener) }()
	log.Printf("NativeLink %s started; TLS listener %s", version, c.Listen)
	select {
	case <-ctx.Done():
	case err = <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Print("HTTP service stopped unexpectedly")
		}
	}
	// Cancel active handlers and their native process groups before waiting for
	// HTTP shutdown, including when one listener fails without an OS signal.
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = pub.Shutdown(shutdown)
	_ = adm.Shutdown(shutdown)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

func admin(args []string) error {
	f := flag.NewFlagSet("admin", flag.ContinueOnError)
	socket := f.String("socket", defaultSocket, "local Unix socket")
	timeout := f.Duration("timeout", 70*time.Second, "local request timeout")
	if err := f.Parse(args); err != nil {
		return err
	}
	args = f.Args()
	if *timeout <= 0 || *timeout > 2*time.Minute {
		return errors.New("admin timeout must be positive and at most two minutes")
	}
	if len(args) == 0 {
		return errors.New("admin commands: devices, invite, mode UUID access|lend|both, retry UUID, revoke UUID")
	}
	var method, path, out string
	var request any
	switch args[0] {
	case "devices":
		method, path = "GET", "/admin/devices"
	case "invite":
		fs := flag.NewFlagSet("invite", flag.ContinueOnError)
		mode := fs.String("mode", "lend", "initial mode: access, lend, both")
		ttl := fs.Duration("expires", 24*time.Hour, "one-time invitation lifetime")
		name := fs.String("name", "NativeLink 路由器", "router display name")
		output := fs.String("out", "", "write private bootstrap JSON to a new file (required)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *output == "" {
			return errors.New("invite requires -out FILE; credentials are not printed to the terminal")
		}
		out = *output
		method, path = "POST", "/admin/invites"
		request = map[string]any{"mode": *mode, "expires_seconds": int64(ttl.Seconds()), "display_name": *name}
	case "mode":
		if len(args) != 3 {
			return errors.New("usage: admin mode UUID access|lend|both")
		}
		method, path = "POST", "/admin/mode"
		request = map[string]string{"device_id": args[1], "mode": args[2]}
	case "retry", "revoke":
		if len(args) != 2 {
			return errors.New("usage: admin retry|revoke UUID")
		}
		method, path = "POST", "/admin/"+args[0]
		request = map[string]string{"device_id": args[1]}
	default:
		return errors.New("unknown admin command")
	}
	var output *os.File
	if out != "" {
		var err error
		output, err = os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer output.Close()
	}
	finished := false
	defer func() {
		if out != "" && !finished {
			_ = os.Remove(out)
		}
	}()
	payload, err := json.Marshal(request)
	if err != nil {
		return err
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", *socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: *timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	req, err := http.NewRequest(method, "http://unix"+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return errors.New("cannot contact local NativeLink service")
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	if err != nil {
		return err
	}
	if len(body) > 4<<20 {
		return errors.New("admin response too large")
	}
	if res.StatusCode != 200 {
		var code struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &code)
		return fmt.Errorf("NativeLink request failed: HTTP %d %s", res.StatusCode, code.Error)
	}
	if output != nil {
		if _, err = output.Write(body); err != nil {
			return err
		}
		if err = output.Sync(); err != nil {
			return err
		}
		finished = true
		fmt.Println("Bootstrap saved:", out)
		return nil
	}
	_, err = os.Stdout.Write(body)
	finished = err == nil
	return err
}
