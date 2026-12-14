package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	ErrNativeCall  = errors.New("native operation failed")
	ErrOwnership   = errors.New("native device ownership does not match")
	ErrCheckpoint  = errors.New("native provisioning checkpoint failed")
	ErrSavedConfig = errors.New("invalid saved native configuration")
)

var (
	deviceIDPattern  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	interfacePattern = regexp.MustCompile(`^wg[0-9]{1,10}$`)
	idPattern        = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
	parameterPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

const maxNativeOutput = 4 << 20

// Runner receives a program and separate arguments. The production runner never
// constructs a shell command and never exposes native stderr to the caller.
type Runner func(context.Context, string, ...string) ([]byte, error)

// Adapter is for NativeRouting 1.0 / iKuai 3.7.27. Its native operations must
// only be used for provisioning, changes, explicit retry, and revocation. Normal
// device configuration refreshes should read the service's committed config.
type Adapter struct {
	apiPath  string
	endpoint string
	mu       sync.Mutex

	// Set before serving requests. The service already holds its state mutex;
	// this callback must persist that state without locking the same mutex again.
	OnCheckpoint func(*Device) error
	// Optional fixture injection. Set before serving requests; nil uses exec.
	Runner Runner
}

func NewAdapter(apiPath, endpointIPv4 string) (*Adapter, error) {
	if !filepath.IsAbs(apiPath) || strings.ContainsAny(apiPath, "\x00\r\n") {
		return nil, errors.New("native API path must be absolute")
	}
	endpoint, err := validIPv4(endpointIPv4)
	if err != nil {
		return nil, errors.New("native endpoint must be a usable IPv4 address")
	}
	return &Adapter{apiPath: filepath.Clean(apiPath), endpoint: endpoint}, nil
}

// nativeScalar handles both SQLite numeric values and strings emitted by the
// firmware's JSON helpers. It does not accept arrays, objects, or booleans.
type nativeScalar string

func (s *nativeScalar) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) {
		*s = ""
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*s = nativeScalar(v)
		return nil
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return ErrSavedConfig
		}
	}
	if len(b) == 0 {
		return ErrSavedConfig
	}
	*s = nativeScalar(b)
	return nil
}

type nativeInterface struct {
	ID        nativeScalar `json:"id"`
	Name      string       `json:"name"`
	Enabled   string       `json:"enabled"`
	Interface string       `json:"interface"`
	Address   string       `json:"local_address"`
	Port      nativeScalar `json:"local_listenport"`
	PublicKey string       `json:"local_publickey"`
	MTU       nativeScalar `json:"mtu"`
}

type nativePeer struct {
	ID             nativeScalar `json:"id"`
	Interface      string       `json:"interface"`
	Enabled        string       `json:"enabled"`
	Comment        string       `json:"comment"`
	PublicKey      string       `json:"peer_publickey"`
	PrivateKey     string       `json:"peer_privatekey"`
	PresharedKey   string       `json:"presharedkey"`
	AllowedIPs     string       `json:"allowips"`
	Endpoint       string       `json:"endpoint"`
	EndpointPort   nativeScalar `json:"endpoint_port"`
	Keepalive      nativeScalar `json:"keepalive"`
	ExitPeer       string       `json:"exit_peer"`
	Mode           string       `json:"native_role"`
	ClientEndpoint string       `json:"client_endpoint"`
	ClientDNS      string       `json:"client_dns"`
	SiteLocal      string       `json:"site_local"`
	SiteRemote     string       `json:"site_remote"`
}

type nativeState struct {
	Interfaces     []nativeInterface `json:"iface_data"`
	Peers          []nativePeer      `json:"data"`
	InterfaceTotal nativeScalar      `json:"iface_total"`
	PeerTotal      nativeScalar      `json:"total"`
}

type nativeDefaults struct {
	Interface struct {
		Name    string       `json:"name"`
		Address string       `json:"local_address"`
		Port    nativeScalar `json:"local_listenport"`
	} `json:"iface_defaults"`
	Peer struct {
		Interface  string `json:"interface"`
		AllowedIPs string `json:"allowips"`
		DNS        string `json:"client_dns"`
	} `json:"peer_defaults"`
}

type nativeKeys struct {
	Public  string `json:"pubkey"`
	Private string `json:"privatekey"`
}

type savedExport struct {
	Peer         nativePeer      `json:"peer"`
	Interface    nativeInterface `json:"iface"`
	KeypairValid bool            `json:"keypair_valid"`
}

type limitedOutput struct{ bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxNativeOutput {
		return 0, errors.New("native output too large")
	}
	return b.Buffer.Write(p)
}

func execRunner(ctx context.Context, program string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	// func_api.sh launches another native shell. Killing only that outer
	// wrapper can leave its child applying configuration after a timeout and
	// retaining stdout, making Wait block indefinitely. Isolate this invocation
	// in its own process group and cancel the entire group we created.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stopGroup := func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.Cancel = stopGroup
	cmd.WaitDelay = 2 * time.Second
	var out limitedOutput
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		// Also clean up a descendant that retained the pipe after its wrapper
		// exited normally. Successful, closed native commands are not disturbed.
		_ = stopGroup()
	}
	return out.Bytes(), err
}

func (a *Adapter) call(ctx context.Context, action string, params map[string]string, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch action {
	case "show", "iface_add", "iface_up", "iface_down", "iface_del", "add", "edit", "up", "down", "del":
	default:
		return ErrNativeCall
	}
	args := []string{"wireguard", action}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := params[k]
		// func_api.sh eventually forwards key=value through the native parser.
		// Preserve the native HTTP API's metacharacter restrictions even though
		// this adapter already invokes the wrapper with an argv vector.
		if !parameterPattern.MatchString(k) || len(v) > 1024 || strings.ContainsAny(v, "'\"`$&;\\|\r\n\t \x00") {
			return ErrSavedConfig
		}
		args = append(args, k+"="+v)
	}
	run := a.Runner
	if run == nil {
		run = execRunner
	}
	callCtx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	raw, err := run(callCtx, a.apiPath, args...)
	if err != nil || len(raw) > maxNativeOutput {
		return fmt.Errorf("%w: %s", ErrNativeCall, action)
	}
	var reply struct {
		Result int             `json:"Result"`
		Data   json.RawMessage `json:"Data"`
	}
	if json.Unmarshal(raw, &reply) != nil || reply.Result != 30000 {
		return fmt.Errorf("%w: %s", ErrNativeCall, action)
	}
	if out != nil && (len(reply.Data) == 0 || json.Unmarshal(reply.Data, out) != nil) {
		return ErrSavedConfig
	}
	return nil
}

func (a *Adapter) inspect(ctx context.Context) (*nativeState, error) {
	var state nativeState
	if err := a.call(ctx, "show", map[string]string{"TYPE": "iface_data,data,iface_total,total", "limit": "0,65536"}, &state); err != nil {
		return nil, err
	}
	if state.Interfaces == nil || state.Peers == nil {
		return nil, ErrSavedConfig
	}
	// Ownership checks require the complete inventory. Never treat an omitted
	// page, a native row limit, or concurrent count drift as absence of a peer.
	interfaces, e1 := boundedInt(state.InterfaceTotal, 0, 65536, -1)
	peers, e2 := boundedInt(state.PeerTotal, 0, 65536, -1)
	if e1 != nil || e2 != nil || interfaces != len(state.Interfaces) || peers != len(state.Peers) {
		return nil, ErrSavedConfig
	}
	return &state, nil
}

func ownerComment(d *Device) string { return "nativelink:" + d.ID }

func validateDevice(d *Device) error {
	if d == nil || !deviceIDPattern.MatchString(d.ID) {
		return ErrOwnership
	}
	if d.Interface == "" {
		if d.InterfaceID != "" || d.InterfacePublicKey != "" || d.PeerID != "" || d.PeerPublicKey != "" {
			return ErrOwnership
		}
		return nil
	}
	if !interfacePattern.MatchString(d.Interface) || !validKey(d.InterfacePublicKey) ||
		(d.InterfaceID != "" && !idPattern.MatchString(d.InterfaceID)) ||
		(d.PeerID != "" && !idPattern.MatchString(d.PeerID)) ||
		(d.PeerPublicKey != "" && !validKey(d.PeerPublicKey)) {
		return ErrOwnership
	}
	return nil
}

// owned uses a pre-persisted server public key as well as names, native IDs and
// the device-specific peer comment. A name or comment alone is not ownership.
// An administrator-modified or shared interface is refused, never adopted.
func owned(d *Device, state *nativeState) (*nativeInterface, *nativePeer, error) {
	var iface *nativeInterface
	var peer *nativePeer
	for i := range state.Interfaces {
		row := &state.Interfaces[i]
		if (d.InterfaceID != "" && string(row.ID) == d.InterfaceID && row.Name != d.Interface) ||
			(d.InterfacePublicKey != "" && row.PublicKey == d.InterfacePublicKey && row.Name != d.Interface) {
			return nil, nil, ErrOwnership
		}
		if row.Name != d.Interface || d.Interface == "" {
			continue
		}
		if iface != nil || row.PublicKey != d.InterfacePublicKey || !idPattern.MatchString(string(row.ID)) ||
			(d.InterfaceID != "" && string(row.ID) != d.InterfaceID) {
			return nil, nil, ErrOwnership
		}
		iface = row
	}
	for i := range state.Peers {
		row := &state.Peers[i]
		if d.PeerID != "" && string(row.ID) == d.PeerID && row.Comment != ownerComment(d) {
			return nil, nil, ErrOwnership
		}
		if row.Comment == ownerComment(d) {
			if peer != nil || d.Interface == "" || row.Interface != d.Interface || row.PublicKey != d.PeerPublicKey ||
				!idPattern.MatchString(string(row.ID)) || (d.PeerID != "" && string(row.ID) != d.PeerID) {
				return nil, nil, ErrOwnership
			}
			peer = row
		} else if d.Interface != "" && row.Interface == d.Interface {
			return nil, nil, ErrOwnership
		}
	}
	if peer != nil && iface == nil {
		return nil, nil, ErrOwnership
	}
	return iface, peer, nil
}

func (a *Adapter) checkpoint(d *Device) error {
	if a.OnCheckpoint == nil || a.OnCheckpoint(d) != nil {
		return ErrCheckpoint
	}
	return nil
}

func (a *Adapter) record(d *Device, iface *nativeInterface, peer *nativePeer) error {
	changed := false
	if iface != nil && d.InterfaceID != string(iface.ID) {
		d.InterfaceID = string(iface.ID)
		changed = true
	}
	if peer != nil && d.PeerID != string(peer.ID) {
		d.PeerID = string(peer.ID)
		changed = true
	}
	if changed {
		return a.checkpoint(d)
	}
	return nil
}

func (a *Adapter) keys(ctx context.Context) (*nativeKeys, error) {
	var keys nativeKeys
	if err := a.call(ctx, "show", map[string]string{"TYPE": "gen_privatekey"}, &keys); err != nil {
		return nil, err
	}
	if !matchingKeypair(keys.Private, keys.Public) {
		return nil, ErrSavedConfig
	}
	return &keys, nil
}

// reconcile also runs after native errors: an operation may have saved its DB
// row before failing, or its successful response may have been lost. Finding a
// row records ownership but never turns the failed operation into success.
func (a *Adapter) reconcile(ctx context.Context, d *Device, nativeErr error) (*nativeInterface, *nativePeer, error) {
	state, err := a.inspect(ctx)
	if err != nil {
		if nativeErr != nil {
			return nil, nil, nativeErr
		}
		return nil, nil, err
	}
	iface, peer, err := owned(d, state)
	if err != nil {
		return nil, nil, err
	}
	if err = a.record(d, iface, peer); err != nil {
		return nil, nil, err
	}
	if nativeErr != nil {
		return nil, nil, nativeErr
	}
	return iface, peer, nil
}

func (a *Adapter) Ensure(ctx context.Context, d *Device) (json.RawMessage, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := validateDevice(d); err != nil {
		return nil, err
	}
	if !ValidMode(d.Mode) {
		return nil, ErrSavedConfig
	}
	if a.OnCheckpoint == nil {
		return nil, ErrCheckpoint
	}
	state, err := a.inspect(ctx)
	if err != nil {
		return nil, err
	}
	iface, peer, err := owned(d, state)
	if err != nil {
		return nil, err
	}
	if iface == nil {
		var defaults nativeDefaults
		if err = a.call(ctx, "show", map[string]string{"TYPE": "defaults"}, &defaults); err != nil {
			return nil, err
		}
		name := d.Interface
		if name == "" {
			name = defaults.Interface.Name
		}
		if !interfacePattern.MatchString(name) {
			return nil, ErrSavedConfig
		}
		if _, err = interfaceAddress(defaults.Interface.Address); err != nil {
			return nil, err
		}
		if _, err = boundedInt(defaults.Interface.Port, 1, 65535, -1); err != nil {
			return nil, err
		}
		keys, err := a.keys(ctx)
		if err != nil {
			return nil, err
		}
		d.Interface, d.InterfacePublicKey = name, keys.Public
		d.InterfaceID, d.PeerID, d.PeerPublicKey = "", "", ""
		if err = a.checkpoint(d); err != nil {
			return nil, err
		}
		err = a.call(ctx, "iface_add", map[string]string{
			"enabled": "yes", "name": name, "interface": "auto", "mtu": "1360",
			"local_address": defaults.Interface.Address, "local_listenport": string(defaults.Interface.Port),
			"local_privatekey": keys.Private, "local_publickey": keys.Public,
		}, nil)
		iface, peer, err = a.reconcile(ctx, d, err)
		if err != nil {
			return nil, err
		}
		if iface == nil {
			return nil, ErrSavedConfig
		}
	} else if err = a.record(d, iface, peer); err != nil {
		return nil, err
	}
	if iface.Enabled != "yes" && iface.Enabled != "no" {
		return nil, ErrSavedConfig
	}
	if iface.Enabled == "no" {
		if err = a.call(ctx, "iface_up", map[string]string{"id": string(iface.ID)}, nil); err != nil {
			return nil, err
		}
		iface, peer, err = a.reconcile(ctx, d, nil)
		if err != nil {
			return nil, err
		}
		if iface == nil || iface.Enabled != "yes" {
			return nil, ErrSavedConfig
		}
	}
	dns, err := interfaceAddress(iface.Address)
	if err != nil {
		return nil, err
	}
	if peer == nil {
		var defaults nativeDefaults
		if err = a.call(ctx, "show", map[string]string{"TYPE": "defaults", "interface": d.Interface}, &defaults); err != nil {
			return nil, err
		}
		if defaults.Peer.Interface != d.Interface || defaults.Peer.DNS != dns {
			return nil, ErrSavedConfig
		}
		if _, err = peerAddress(defaults.Peer.AllowedIPs); err != nil {
			return nil, err
		}
		keys, err := a.keys(ctx)
		if err != nil {
			return nil, err
		}
		d.PeerID, d.PeerPublicKey = "", keys.Public
		if err = a.checkpoint(d); err != nil {
			return nil, err
		}
		peer = &nativePeer{Enabled: "yes", Interface: d.Interface, Comment: ownerComment(d), PublicKey: keys.Public,
			PrivateKey: keys.Private, AllowedIPs: defaults.Peer.AllowedIPs, Keepalive: "25", Mode: d.Mode,
			ExitPeer: exitFor(d.Mode), ClientEndpoint: a.endpoint, ClientDNS: dns}
		err = a.call(ctx, "add", peerParams(*peer), nil)
		iface, peer, err = a.reconcile(ctx, d, err)
		if err != nil {
			return nil, err
		}
		if iface == nil || peer == nil {
			return nil, ErrSavedConfig
		}
	} else {
		if peer.SiteLocal != "" || peer.SiteRemote != "" || !ValidMode(peer.Mode) || peer.ExitPeer != exitFor(peer.Mode) ||
			!matchingKeypair(peer.PrivateKey, peer.PublicKey) {
			return nil, ErrSavedConfig
		}
		if _, err = peerAddress(peer.AllowedIPs); err != nil {
			return nil, err
		}
		if peer.PresharedKey != "" && !validKey(peer.PresharedKey) {
			return nil, ErrSavedConfig
		}
		keep, err := boundedInt(peer.Keepalive, 0, 65535, 25)
		if err != nil {
			return nil, err
		}
		if d.Mode == "lend" && keep == 0 {
			keep = 25
		}
		if peer.Mode != d.Mode || peer.ClientEndpoint != a.endpoint || peer.ClientDNS != dns ||
			peer.Endpoint != "" || peer.EndpointPort != "" || string(peer.Keepalive) != strconv.Itoa(keep) {
			updated := *peer
			updated.Mode, updated.ExitPeer = d.Mode, exitFor(d.Mode)
			updated.ClientEndpoint, updated.ClientDNS = a.endpoint, dns
			updated.Endpoint, updated.EndpointPort, updated.Keepalive = "", "", nativeScalar(strconv.Itoa(keep))
			params := peerParams(updated)
			params["id"], params["native_origin_role"], params["native_origin_exit"] = string(peer.ID), peer.Mode, peer.ExitPeer
			err = a.call(ctx, "edit", params, nil)
			iface, peer, err = a.reconcile(ctx, d, err)
			if err != nil {
				return nil, err
			}
			if iface == nil || peer == nil {
				return nil, ErrSavedConfig
			}
		}
		// Reapply through the native synchronization path, including a prior
		// attempt which saved a row but failed before applying it to the kernel.
		if err = a.call(ctx, "up", map[string]string{"id": string(peer.ID)}, nil); err != nil {
			return nil, err
		}
	}
	var exported struct {
		Saved savedExport `json:"client_export"`
	}
	if err = a.call(ctx, "show", map[string]string{"TYPE": "client_export", "peer_id": d.PeerID}, &exported); err != nil {
		return nil, err
	}
	s := exported.Saved
	checkState := &nativeState{Interfaces: []nativeInterface{s.Interface}, Peers: []nativePeer{s.Peer}}
	ownedInterface, ownedPeer, err := owned(d, checkState)
	if err != nil {
		return nil, err
	}
	if ownedInterface == nil || ownedPeer == nil {
		return nil, ErrOwnership
	}
	if s.Peer.Mode != d.Mode || s.Peer.ClientEndpoint != a.endpoint {
		return nil, ErrSavedConfig
	}
	return buildConfig(s)
}

func exitFor(mode string) string {
	if mode == "access" {
		return "no"
	}
	return "yes"
}

func peerParams(p nativePeer) map[string]string {
	return map[string]string{
		"enabled": p.Enabled, "interface": p.Interface, "comment": p.Comment,
		"peer_publickey": p.PublicKey, "peer_privatekey": p.PrivateKey, "presharedkey": p.PresharedKey,
		"allowips": p.AllowedIPs, "keepalive": string(p.Keepalive), "endpoint": p.Endpoint, "endpoint_port": string(p.EndpointPort),
		"native_role": p.Mode, "exit_peer": p.ExitPeer, "site_local": p.SiteLocal, "site_remote": p.SiteRemote,
		"client_endpoint": p.ClientEndpoint, "client_dns": p.ClientDNS,
	}
}

func (a *Adapter) Revoke(ctx context.Context, d *Device) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := validateDevice(d); err != nil {
		return err
	}
	if a.OnCheckpoint == nil {
		return ErrCheckpoint
	}
	state, err := a.inspect(ctx)
	if err != nil {
		return err
	}
	iface, peer, err := owned(d, state)
	if err != nil {
		return err
	}
	if err = a.record(d, iface, peer); err != nil {
		return err
	}
	if peer != nil {
		if err = a.call(ctx, "down", map[string]string{"id": string(peer.ID)}, nil); err != nil {
			return err
		}
		iface, peer, err = a.reconcile(ctx, d, nil)
		if err != nil {
			return err
		}
		if peer != nil {
			err = a.call(ctx, "del", map[string]string{"id": string(peer.ID)}, nil)
			iface, peer, err = a.reconcile(ctx, d, err)
			if err != nil {
				return err
			}
			if peer != nil {
				return ErrSavedConfig
			}
		}
	}
	if d.PeerID != "" {
		d.PeerID = ""
		if err = a.checkpoint(d); err != nil {
			return err
		}
	}
	if iface != nil {
		// Confirm removal of the dedicated kernel interface before deleting its
		// row, so a lost iface_del reply is safely recoverable on the next retry.
		if err = a.call(ctx, "iface_down", map[string]string{"id": string(iface.ID)}, nil); err != nil {
			return err
		}
		iface, peer, err = a.reconcile(ctx, d, nil)
		if err != nil {
			return err
		}
		if peer != nil {
			return ErrOwnership
		}
		if iface != nil {
			err = a.call(ctx, "iface_del", map[string]string{"id": string(iface.ID)}, nil)
			iface, peer, err = a.reconcile(ctx, d, err)
			if err != nil {
				return err
			}
			if iface != nil || peer != nil {
				return ErrSavedConfig
			}
		}
	}
	d.Interface, d.InterfaceID, d.InterfacePublicKey, d.PeerID, d.PeerPublicKey = "", "", "", "", ""
	return a.checkpoint(d)
}
