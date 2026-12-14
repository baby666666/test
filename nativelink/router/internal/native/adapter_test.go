package native

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// This fixture models the native wrapper contract: iface_add does NOT return a
// RowId, add does, and native database writes can precede failed/lost responses.
// It never invokes a shell or changes any network interface on the test host.
type nativeFixture struct {
	interfaces []nativeInterface
	peers      []nativePeer
	keyCounter int
	calls      []fixtureCall
	failBefore string
	lostAfter  string
	failApply  string
	active     bool
}

type fixtureCall struct {
	action string
	params map[string]string
}

func fixtureKeys(seed string) (string, string) {
	b := sha256.Sum256([]byte("public-test-fixture:" + seed))
	k, _ := ecdh.X25519().NewPrivateKey(b[:])
	return base64.StdEncoding.EncodeToString(b[:]), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func nativeOK(data any, rowID int) []byte {
	r := map[string]any{"Result": 30000, "ErrMsg": "Success"}
	if data != nil {
		r["Data"] = data
	}
	if rowID != 0 {
		r["RowId"] = rowID
	}
	b, _ := json.Marshal(r)
	return b
}

func (f *nativeFixture) run(_ context.Context, program string, args ...string) ([]byte, error) {
	if program != "/fixture/func_api.sh" || len(args) < 2 || args[0] != "wireguard" {
		return nil, errors.New("invalid fixture invocation")
	}
	action := args[1]
	p := map[string]string{}
	for _, arg := range args[2:] {
		k, v, ok := strings.Cut(arg, "=")
		if !ok {
			return nil, errors.New("invalid fixture parameter")
		}
		p[k] = v
	}
	f.calls = append(f.calls, fixtureCall{action, p})
	if f.failBefore == action {
		f.failBefore = ""
		return nil, errors.New("TEST_NATIVE_SECRET_SENTINEL")
	}
	var response []byte
	switch action {
	case "show":
		switch p["TYPE"] {
		case "iface_data,data,iface_total,total":
			if f.interfaces == nil {
				f.interfaces = []nativeInterface{}
			}
			if f.peers == nil {
				f.peers = []nativePeer{}
			}
			response = nativeOK(nativeState{Interfaces: f.interfaces, Peers: f.peers,
				InterfaceTotal: nativeScalar(strconv.Itoa(len(f.interfaces))), PeerTotal: nativeScalar(strconv.Itoa(len(f.peers)))}, 0)
		case "defaults":
			var d nativeDefaults
			d.Interface.Name, d.Interface.Address, d.Interface.Port = "wg1", "10.100.1.1/24", "50001"
			if p["interface"] != "" {
				d.Peer.Interface, d.Peer.AllowedIPs, d.Peer.DNS = p["interface"], "10.100.1.2/32", "10.100.1.1"
			}
			response = nativeOK(d, 0)
		case "gen_privatekey":
			f.keyCounter++
			private, public := fixtureKeys(strconv.Itoa(f.keyCounter))
			response = nativeOK(nativeKeys{Public: public, Private: private}, 0)
		case "client_export":
			for _, peer := range f.peers {
				if string(peer.ID) != p["peer_id"] {
					continue
				}
				for _, iface := range f.interfaces {
					if iface.Name == peer.Interface && peer.Enabled == "yes" && iface.Enabled == "yes" && f.active {
						response = nativeOK(map[string]any{"client_export": savedExport{peer, iface, true}}, 0)
					}
				}
			}
		}
	case "iface_add":
		for _, row := range f.interfaces {
			if row.Name == p["name"] {
				return []byte(`{"Result":30002}`), nil
			}
		}
		f.interfaces = append(f.interfaces, nativeInterface{ID: "11", Name: p["name"], Enabled: p["enabled"], Interface: p["interface"],
			Address: p["local_address"], Port: nativeScalar(p["local_listenport"]), PublicKey: p["local_publickey"], MTU: nativeScalar(p["mtu"])})
		response = nativeOK(nil, 0) // The real wrapper discards iface_add's stdout ID.
	case "add", "edit":
		row := nativePeer{ID: "22", Interface: p["interface"], Enabled: p["enabled"], Comment: p["comment"],
			PublicKey: p["peer_publickey"], PrivateKey: p["peer_privatekey"], PresharedKey: p["presharedkey"],
			AllowedIPs: p["allowips"], Endpoint: p["endpoint"], EndpointPort: nativeScalar(p["endpoint_port"]), Keepalive: nativeScalar(p["keepalive"]),
			ExitPeer: p["exit_peer"], Mode: p["native_role"], ClientEndpoint: p["client_endpoint"], ClientDNS: p["client_dns"], SiteLocal: p["site_local"], SiteRemote: p["site_remote"]}
		if action == "add" {
			if len(f.peers) > 0 {
				return []byte(`{"Result":30001}`), nil
			}
			f.peers = append(f.peers, row)
			response = nativeOK(nil, 22)
		} else {
			for i, old := range f.peers {
				if string(old.ID) == p["id"] {
					if old.Mode != p["native_origin_role"] || old.ExitPeer != p["native_origin_exit"] {
						return []byte(`{"Result":30002}`), nil
					}
					row.ID, row.Enabled = old.ID, old.Enabled
					f.peers[i] = row
					response = nativeOK(nil, 0)
				}
			}
		}
		f.active = true
	case "up", "down", "del":
		for i, row := range f.peers {
			if string(row.ID) != p["id"] {
				continue
			}
			if action == "del" {
				f.peers = append(f.peers[:i], f.peers[i+1:]...)
			} else if action == "down" {
				f.peers[i].Enabled = "no"
			} else {
				f.peers[i].Enabled = "yes"
			}
			f.active = action == "up"
			response = nativeOK(nil, 0)
			break
		}
	case "iface_up", "iface_down", "iface_del":
		for i, row := range f.interfaces {
			if string(row.ID) != p["id"] {
				continue
			}
			if action == "iface_del" {
				if len(f.peers) != 0 {
					return []byte(`{"Result":30002}`), nil
				}
				f.interfaces = append(f.interfaces[:i], f.interfaces[i+1:]...)
			} else if action == "iface_up" {
				f.interfaces[i].Enabled = "yes"
			} else {
				f.interfaces[i].Enabled = "no"
				f.active = false
			}
			response = nativeOK(nil, 0)
			break
		}
	}
	if f.failApply == action {
		f.failApply = ""
		f.active = false
		return []byte(`{"Result":30002,"ErrMsg":"TEST_NATIVE_SECRET_SENTINEL"}`), nil
	}
	if f.lostAfter == action {
		f.lostAfter = ""
		return nil, errors.New("TEST_NATIVE_SECRET_SENTINEL")
	}
	if response == nil {
		return nil, errors.New("unhandled native fixture request")
	}
	return response, nil
}

func (f *nativeFixture) count(action string) int {
	n := 0
	for _, c := range f.calls {
		if c.action == action {
			n++
		}
	}
	return n
}

func newTestDevice() *Device {
	return &Device{ID: "c901e6d2-8cb8-4ff4-b7e3-e17ada188bf5", Mode: "lend", Status: "provisioning", Platform: "android"}
}

func newFixtureAdapter(t *testing.T, f *nativeFixture, stored **Device) *Adapter {
	t.Helper()
	a, err := NewAdapter("/fixture/func_api.sh", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	a.Runner = f.run
	a.OnCheckpoint = func(d *Device) error { clone := *d; *stored = &clone; return nil }
	return a
}

func TestProvisionAndIdempotentRetry(t *testing.T) {
	f, d := &nativeFixture{}, newTestDevice()
	var saved *Device
	a := newFixtureAdapter(t, f, &saved)
	config, err := a.Ensure(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if d.InterfaceID != "11" || d.PeerID != "22" || saved == nil || !f.active {
		t.Fatal("native IDs and active state must come from verified saved rows")
	}
	d.Config = config
	second, err := a.Ensure(context.Background(), d)
	if err != nil || !reflect.DeepEqual(config, second) {
		t.Fatal("retry must return the same complete profile", err)
	}
	if f.count("iface_add") != 1 || f.count("add") != 1 {
		t.Fatal("retry allocated duplicate native objects")
	}
	if f.peers[0].Mode != "lend" || f.peers[0].ExitPeer != "yes" {
		t.Fatal("initial device is not lend-only")
	}
}

func TestRecoverNativeWriteWithLostOrFailedReply(t *testing.T) {
	for _, failure := range []string{"lost-iface_add", "lost-add", "apply-add", "before-iface_add", "before-add"} {
		t.Run(failure, func(t *testing.T) {
			f, d := &nativeFixture{}, newTestDevice()
			kind, action, _ := strings.Cut(failure, "-")
			if kind == "lost" {
				f.lostAfter = action
			} else if kind == "apply" {
				f.failApply = action
			} else {
				f.failBefore = action
			}
			var stored *Device
			a := newFixtureAdapter(t, f, &stored)
			_, err := a.Ensure(context.Background(), d)
			if err == nil || strings.Contains(err.Error(), "SECRET") {
				t.Fatal("native failure must be returned without raw output")
			}
			if stored == nil || stored.InterfacePublicKey == "" {
				t.Fatal("ownership not checkpointed before native write")
			}
			// Simulate process restart: only the last persisted device survives.
			d = stored
			a = newFixtureAdapter(t, f, &stored)
			if _, err = a.Ensure(context.Background(), d); err != nil {
				t.Fatal("reconciliation failed", err)
			}
			if len(f.interfaces) != 1 || len(f.peers) != 1 || !f.active {
				t.Fatal("retry did not recover exactly one live device")
			}
			if kind != "before" && (f.count("iface_add") != 1 || f.count("add") != 1) {
				t.Fatal("persisted row was recreated after a lost reply")
			}
		})
	}
}

func TestCheckpointsPrecedeMutationAndRecoverBeforeIDSave(t *testing.T) {
	f, d := &nativeFixture{}, newTestDevice()
	var stored *Device
	a := newFixtureAdapter(t, f, &stored)
	a.OnCheckpoint = func(*Device) error { return errors.New("TEST_STORAGE_SECRET") }
	if _, err := a.Ensure(context.Background(), d); !errors.Is(err, ErrCheckpoint) {
		t.Fatal("expected durable checkpoint error")
	}
	if f.count("iface_add") != 0 || f.count("add") != 0 {
		t.Fatal("mutation occurred without durable ownership")
	}

	f, d = &nativeFixture{}, newTestDevice()
	a = newFixtureAdapter(t, f, &stored)
	var last *Device
	a.OnCheckpoint = func(d *Device) error {
		if d.InterfaceID != "" {
			return errors.New("ID checkpoint unavailable")
		}
		copy := *d
		last = &copy
		return nil
	}
	if _, err := a.Ensure(context.Background(), d); !errors.Is(err, ErrCheckpoint) {
		t.Fatal("expected post-create checkpoint error")
	}
	if last == nil || len(f.interfaces) != 1 {
		t.Fatal("fixture did not reach creation window")
	}
	a = newFixtureAdapter(t, f, &stored)
	if _, err := a.Ensure(context.Background(), last); err != nil {
		t.Fatal(err)
	}
	if f.count("iface_add") != 1 {
		t.Fatal("lost native ID caused duplicate interface")
	}
}

func TestModesSwitchThroughNativeOriginGuard(t *testing.T) {
	f, d := &nativeFixture{}, newTestDevice()
	var saved *Device
	a := newFixtureAdapter(t, f, &saved)
	for _, mode := range []string{"lend", "access", "both", "lend"} {
		d.Mode = mode
		config, err := a.Ensure(context.Background(), d)
		if err != nil {
			t.Fatalf("mode %s: %v", mode, err)
		}
		if f.peers[0].Mode != mode || f.peers[0].ExitPeer != exitFor(mode) {
			t.Fatal("native direction did not change")
		}
		var p map[string]any
		if json.Unmarshal(config, &p) != nil {
			t.Fatal("invalid profile")
		}
		route := p["route"].(map[string]any)
		if mode == "lend" {
			if _, exists := p["inbounds"]; exists {
				t.Fatal("lend mode must not redirect the phone's own traffic")
			}
			if route["final"] != "phone-internet" {
				t.Fatal("lend route does not use the phone network")
			}
		} else {
			if route["final"] != "router-wg" || p["dns"] == nil {
				t.Fatal("phone-origin traffic and DNS must use router WG")
			}
			rules := route["rules"].([]any)
			last := rules[len(rules)-1].(map[string]any)
			if mode == "access" && last["action"] != "reject" {
				t.Fatal("access must reject reverse initiation")
			}
			if mode == "both" && last["outbound"] != "phone-internet" {
				t.Fatal("both must not return reverse flows into the same WG endpoint")
			}
		}
	}
	if f.count("edit") != 3 || f.count("iface_add") != 1 || f.count("add") != 1 {
		t.Fatal("mode change must reuse the same device")
	}
}

func TestModeApplyFailureKeepsOldConfigUntilRetry(t *testing.T) {
	f, d := &nativeFixture{}, newTestDevice()
	var saved *Device
	a := newFixtureAdapter(t, f, &saved)
	old, err := a.Ensure(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	d.Config = old
	d.Mode = "both"
	// The caller persists the desired mode before invoking the adapter.
	if err = a.OnCheckpoint(d); err != nil {
		t.Fatal(err)
	}
	f.failApply = "edit"
	if profile, err := a.Ensure(context.Background(), d); err == nil || profile != nil {
		t.Fatal("failed native direction apply returned a new profile")
	}
	if !reflect.DeepEqual(d.Config, old) || f.active {
		t.Fatal("failed apply overwrote committed config or stayed active")
	}
	a = newFixtureAdapter(t, f, &saved)
	d = saved
	profile, err := a.Ensure(context.Background(), d)
	if err != nil || profile == nil || !f.active {
		t.Fatal("failed mode change did not reconcile via native up", err)
	}
	if f.count("edit") != 1 || f.count("iface_add") != 1 || f.count("add") != 1 {
		t.Fatal("mode recovery recreated or reapplied saved objects unnecessarily")
	}
}

func TestExportMustMatchRequestedDevice(t *testing.T) {
	f, d := &nativeFixture{}, newTestDevice()
	var saved *Device
	a := newFixtureAdapter(t, f, &saved)
	if _, err := a.Ensure(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	a.Runner = func(ctx context.Context, program string, args ...string) ([]byte, error) {
		for _, arg := range args {
			if arg != "TYPE=client_export" {
				continue
			}
			foreign := configFixture()
			foreign.Peer.ID, foreign.Interface.ID = "52", "51"
			foreign.Peer.Interface, foreign.Interface.Name = "wg9", "wg9"
			foreign.Peer.Comment = "nativelink:afdb19df-9c90-454b-894a-f884861c62d3"
			return nativeOK(map[string]any{"client_export": foreign}, 0), nil
		}
		return f.run(ctx, program, args...)
	}
	if config, err := a.Ensure(context.Background(), d); !errors.Is(err, ErrOwnership) || config != nil {
		t.Fatal("another device's valid snapshot was exported")
	}
}

func TestRefuseForeignOrReplacedNativeObjects(t *testing.T) {
	for _, change := range []string{"server-key", "peer-key", "comment", "sibling", "reused-interface-id"} {
		t.Run(change, func(t *testing.T) {
			f, d := &nativeFixture{}, newTestDevice()
			var saved *Device
			a := newFixtureAdapter(t, f, &saved)
			if _, err := a.Ensure(context.Background(), d); err != nil {
				t.Fatal(err)
			}
			_, foreignPub := fixtureKeys("foreign")
			switch change {
			case "server-key":
				f.interfaces[0].PublicKey = foreignPub
			case "peer-key":
				f.peers[0].PublicKey = foreignPub
			case "comment":
				f.peers[0].Comment = "administrator-record"
			case "sibling":
				f.peers = append(f.peers, nativePeer{ID: "23", Interface: d.Interface, Comment: "unrelated", PublicKey: foreignPub})
			case "reused-interface-id":
				f.interfaces[0].Name = "wg9"
			}
			f.calls = nil
			if _, err := a.Ensure(context.Background(), d); !errors.Is(err, ErrOwnership) {
				t.Fatal("ensure adopted an unrelated object", err)
			}
			if err := a.Revoke(context.Background(), d); !errors.Is(err, ErrOwnership) {
				t.Fatal("revoke touched an unrelated object", err)
			}
			for _, call := range f.calls {
				if call.action != "show" {
					t.Fatal("ownership failure performed a mutation")
				}
			}
		})
	}
}

func TestRevokeSequenceAndLostReplies(t *testing.T) {
	for _, lost := range []string{"", "down", "del", "iface_down", "iface_del"} {
		t.Run("lost-"+lost, func(t *testing.T) {
			f, d := &nativeFixture{}, newTestDevice()
			var saved *Device
			a := newFixtureAdapter(t, f, &saved)
			if _, err := a.Ensure(context.Background(), d); err != nil {
				t.Fatal(err)
			}
			f.calls = nil
			f.lostAfter = lost
			err := a.Revoke(context.Background(), d)
			if lost != "" {
				if err == nil {
					t.Fatal("a lost response cannot be reported as completed revocation")
				}
				a = newFixtureAdapter(t, f, &saved)
				d = saved
				err = a.Revoke(context.Background(), d)
			}
			if err != nil {
				t.Fatal("revocation retry failed", err)
			}
			if len(f.interfaces) != 0 || len(f.peers) != 0 || f.active || d.Interface != "" || d.PeerID != "" {
				t.Fatal("revocation left native state or stale identifiers")
			}
			var actions []string
			for _, c := range f.calls {
				if c.action != "show" {
					actions = append(actions, c.action)
				}
			}
			if lost == "" && !reflect.DeepEqual(actions, []string{"down", "del", "iface_down", "iface_del"}) {
				t.Fatal("wrong safe revocation order", actions)
			}
			if err := a.Revoke(context.Background(), d); err != nil {
				t.Fatal("completed revocation not idempotent", err)
			}
		})
	}
}

func TestMalformedAndUntrustedNativeResponses(t *testing.T) {
	for _, response := range []string{
		`{"Result":30000,"Data":{"iface_data":null,"data":[]}}`,
		`{"Result":30000,"Data":{"iface_data":[],"data":null}}`,
		`{"Result":30000,"Data":{"iface_data":[],"data":[],"iface_total":0,"total":1}}`,
		`{"Result":30000,"Data":{"iface_data":[],"data":[]}}`,
		`{"Result":30002,"ErrMsg":"TEST_NATIVE_SECRET_SENTINEL"}`,
		`{"Result":30000}trailing`,
	} {
		f, d := &nativeFixture{}, newTestDevice()
		var stored *Device
		a := newFixtureAdapter(t, f, &stored)
		a.Runner = func(context.Context, string, ...string) ([]byte, error) { return []byte(response), nil }
		_, err := a.Ensure(context.Background(), d)
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Fatal("untrusted native output accepted or reflected")
		}
	}
	for _, endpoint := range []string{"https://example.test", "example.test", "127.0.0.1", "0.0.0.0", "169.254.1.2", "224.1.1.1", "::1", "203.0.113.1:50001"} {
		if _, err := NewAdapter("/fixture/func_api.sh", endpoint); err == nil {
			t.Fatal("invalid endpoint accepted", endpoint)
		}
	}
	if _, err := NewAdapter("func_api.sh", "203.0.113.10"); err == nil {
		t.Fatal("relative executable accepted")
	}
	var s nativeScalar
	for _, value := range []string{`true`, `{}`, `[]`, `1.5`, `-1`} {
		if json.Unmarshal([]byte(value), &s) == nil {
			t.Fatal("invalid native scalar accepted", value)
		}
	}
	for _, value := range []string{`11`, `"11"`} {
		if err := json.Unmarshal([]byte(value), &s); err != nil || s != "11" {
			t.Fatal("native numeric/string ID rejected", err)
		}
	}
}

func TestNativeCallNeverUsesShellAndRejectsMetacharacters(t *testing.T) {
	a, _ := NewAdapter("/fixture/func_api.sh", "203.0.113.10")
	called := false
	a.Runner = func(_ context.Context, program string, args ...string) ([]byte, error) {
		called = true
		if program != "/fixture/func_api.sh" || strings.Contains(strings.Join(args, " "), "bash -c") {
			return nil, fmt.Errorf("shell invocation")
		}
		return nativeOK(nil, 0), nil
	}
	for _, value := range []string{"value;command", "$(value)", "`value`", "space value", "a\nb", "a|b", "a\\b"} {
		if err := a.call(context.Background(), "add", map[string]string{"comment": value}, nil); err == nil {
			t.Fatal("unsafe native parameter accepted")
		}
	}
	if called {
		t.Fatal("invalid parameters reached native executable")
	}
	if err := a.call(context.Background(), "down", map[string]string{"id": "22"}, nil); err != nil || !called {
		t.Fatal("safe native argv not forwarded", err)
	}
}
