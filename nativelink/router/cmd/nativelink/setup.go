package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/baby666666/test/nativelink/router/internal/builder"
)

type setupInput struct {
	APIURL       string `json:"api_url"`
	EndpointIPv4 string `json:"wireguard_endpoint_ipv4"`
}

type setupView struct {
	Configured   bool   `json:"configured"`
	APIURL       string `json:"api_url"`
	EndpointIPv4 string `json:"wireguard_endpoint_ipv4"`
	ListenPort   int    `json:"listen_port"`
	PrivateCA    bool   `json:"private_ca"`
}

func setup(args []string) error {
	f := flag.NewFlagSet("setup", flag.ContinueOnError)
	path := f.String("config", "/etc/mnt/ikuai/nativelink/settings.json", "local phone-service settings")
	if err := f.Parse(args); err != nil {
		return err
	}
	if len(f.Args()) != 1 {
		return errors.New("setup commands: show | configure (JSON stdin)")
	}
	var result setupView
	var err error
	switch f.Arg(0) {
	case "show":
		result, err = readSetup(*path)
	case "configure":
		var input setupInput
		if err = builder.Decode(os.Stdin, &input); err != nil {
			return errors.New("invalid phone-service setup document")
		}
		result, err = configureSetup(*path, input, time.Now())
	default:
		return errors.New("unknown setup command")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func checkSetupPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("phone-service settings path must be absolute and clean")
	}
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(path, current), string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("phone-service path contains an unavailable or linked component")
		}
	}
	return nil
}

func readSetup(path string) (setupView, error) {
	view := setupView{ListenPort: 19443}
	if err := checkSetupPath(path); err != nil {
		return view, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return view, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 || info.Mode().Perm()&0077 != 0 {
		return view, errors.New("phone-service settings must be a private regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return view, errors.New("phone-service settings are unavailable")
	}
	defer f.Close()
	var value settings
	if err = builder.Decode(f, &value); err != nil {
		return view, errors.New("existing phone-service settings are invalid; they were not replaced")
	}
	origin, err := builder.NormalizeURL(value.APIURL)
	if err != nil || origin != value.APIURL || net.ParseIP(value.EndpointIPv4).To4() == nil {
		return view, errors.New("existing phone-service endpoint settings are invalid; they were not replaced")
	}
	if _, port, splitErr := net.SplitHostPort(value.Listen); splitErr == nil && port != "19443" {
		// Existing deployments can use another local port; keep their settings.
		var parsed int
		for _, ch := range port {
			if ch < '0' || ch > '9' {
				return view, errors.New("existing listen port is invalid")
			}
			parsed = parsed*10 + int(ch-'0')
			if parsed > 65535 {
				return view, errors.New("existing listen port is invalid")
			}
		}
		if parsed == 0 {
			return view, errors.New("existing listen port is invalid")
		}
		view.ListenPort = parsed
	}
	view.Configured, view.APIURL, view.EndpointIPv4 = true, value.APIURL, value.EndpointIPv4
	view.PrivateCA = value.BootstrapCAFile != ""
	return view, nil
}

func configureSetup(path string, input setupInput, now time.Time) (setupView, error) {
	var empty setupView
	if len(input.APIURL) > 512 || len(input.EndpointIPv4) > 15 {
		return empty, errors.New("phone-service endpoint is too long")
	}
	origin, err := builder.NormalizeURL(input.APIURL)
	if err != nil {
		return empty, errors.New("use an HTTPS router address without a path or credentials")
	}
	u, err := url.Parse(origin)
	if err != nil || len(u.Hostname()) > 253 {
		return empty, errors.New("invalid router HTTPS hostname")
	}
	ip := net.ParseIP(input.EndpointIPv4)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
		return empty, errors.New("WireGuard needs a reachable unicast IPv4 address")
	}
	input.APIURL, input.EndpointIPv4 = origin, ip.To4().String()
	if err = checkSetupPath(path); err != nil {
		return empty, err
	}
	base := filepath.Dir(path)
	if err = os.MkdirAll(base, 0700); err != nil {
		return empty, errors.New("cannot create the private phone-service directory")
	}
	info, err := os.Stat(base)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return empty, errors.New("phone-service directory must have private 0700 permissions")
	}
	lockPath := filepath.Join(base, "setup.lock")
	if err = checkSetupPath(lockPath); err != nil {
		return empty, err
	}
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return empty, errors.New("phone-service setup lock unavailable")
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return empty, errors.New("phone-service setup is busy; retry after it completes")
	}
	view, err := readSetup(path)
	if err != nil {
		return empty, err
	}
	if view.Configured {
		if view.APIURL == input.APIURL && view.EndpointIPv4 == input.EndpointIPv4 {
			return view, nil // Lost HTTP replies can safely retry the same setup.
		}
		return empty, errors.New("phone-service identity is already configured; it was not reset or changed")
	}
	// A missing settings file must not silently replace an existing device store.
	if _, err = os.Lstat(filepath.Join(base, "state.json")); !errors.Is(err, os.ErrNotExist) {
		return empty, errors.New("an existing device store needs its original settings restored")
	}
	credentials, err := os.MkdirTemp(base, "tls-nativelink-")
	if err != nil {
		return empty, errors.New("cannot create private TLS material")
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(credentials)
		}
	}()
	materials, err := makeSetupCertificates(u.Hostname(), now.UTC())
	if err != nil {
		return empty, errors.New("cannot create router TLS certificates")
	}
	for name, data := range materials {
		f, openErr := os.OpenFile(filepath.Join(credentials, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if openErr != nil {
			return empty, errors.New("cannot save router TLS certificates")
		}
		_, writeErr := f.Write(data)
		syncErr := f.Sync()
		closeErr := f.Close()
		if errors.Join(writeErr, syncErr, closeErr) != nil {
			return empty, errors.New("cannot save router TLS certificates")
		}
	}
	if err = syncSetupDirectory(credentials); err != nil {
		return empty, err
	}
	value := settings{Listen: ":19443", APIURL: input.APIURL, EndpointIPv4: input.EndpointIPv4,
		CertFile: filepath.Join(credentials, "server.crt"), KeyFile: filepath.Join(credentials, "server.key"),
		BootstrapCAFile: filepath.Join(credentials, "ca.crt"), StateFile: filepath.Join(base, "state.json"),
		AdminSocket: defaultSocket, NativeAPI: "/usr/ikuai/function/func_api.sh"}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return empty, err
	}
	keep, err = saveNewSetup(path, append(data, '\n'))
	if err != nil {
		return empty, err
	}
	return readSetup(path)
}

func syncSetupDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot sync phone-service directory")
	}
	defer f.Close()
	if err = f.Sync(); err != nil {
		return errors.New("cannot sync phone-service directory")
	}
	return nil
}

func saveNewSetup(path string, data []byte) (bool, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".settings-")
	if err != nil {
		return false, errors.New("cannot stage phone-service settings")
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if errors.Join(err, closeErr) != nil {
		return false, errors.New("cannot save phone-service settings")
	}
	// Link publishes the complete 0600 file atomically and refuses overwrite.
	if err = os.Link(f.Name(), path); err != nil {
		return false, errors.New("phone-service settings already exist or cannot be published")
	}
	if err = syncSetupDirectory(filepath.Dir(path)); err != nil {
		return true, err
	}
	return true, nil
}

func makeSetupCertificates(host string, now time.Time) (map[string][]byte, error) {
	serial := func() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)) }
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caSerial, err := serial()
	if err != nil {
		return nil, err
	}
	leafSerial, err := serial()
	if err != nil {
		return nil, err
	}
	ca := &x509.Certificate{SerialNumber: caSerial, Subject: pkix.Name{CommonName: "NativeLink Router CA"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{SerialNumber: leafSerial, Subject: pkix.Name{CommonName: host},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if ip := net.ParseIP(host); ip != nil {
		leaf.IPAddresses = []net.IP{ip}
	} else {
		leaf.DNSNames = []string{host}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caPrivate, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return nil, err
	}
	leafPrivate, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return map[string][]byte{
		"ca.crt": caPEM, "ca.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caPrivate}),
		"server.crt": append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...),
		"server.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafPrivate}),
	}, nil
}
