package native

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
)

// BuildConfig accepts the object returned as Data.client_export by NativeRouting.
// Callers must authenticate and verify device ownership before exposing its
// result. This helper does not perform registration or make native mutations.
func BuildConfig(snapshot json.RawMessage) (json.RawMessage, error) {
	var saved savedExport
	if json.Unmarshal(snapshot, &saved) != nil {
		return nil, ErrSavedConfig
	}
	return buildConfig(saved)
}

func validKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == s
}

func matchingKeypair(private, public string) bool {
	if !validKey(private) || !validKey(public) {
		return false
	}
	b, _ := base64.StdEncoding.DecodeString(private)
	k, err := ecdh.X25519().NewPrivateKey(b)
	return err == nil && base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) == public
}

func validIPv4(value string) (string, error) {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return "", ErrSavedConfig
	}
	b := ip.As4()
	if b[0] == 0 || b[0] >= 224 {
		return "", ErrSavedConfig
	}
	return ip.String(), nil
}

func interfaceAddress(value string) (string, error) {
	p, err := netip.ParsePrefix(value)
	if err != nil || !p.Addr().Is4() {
		return "", ErrSavedConfig
	}
	return validIPv4(p.Addr().String())
}

func peerAddress(value string) (string, error) {
	value = strings.TrimSuffix(value, "/32")
	ip, err := validIPv4(value)
	if err != nil {
		return "", err
	}
	return ip + "/32", nil
}

func boundedInt(value nativeScalar, lo, hi, fallback int) (int, error) {
	if value == "" && fallback >= lo && fallback <= hi {
		return fallback, nil
	}
	n, err := strconv.Atoi(string(value))
	if err != nil || n < lo || n > hi {
		return 0, ErrSavedConfig
	}
	return n, nil
}

// buildConfig is a typed translation of NativeRouting's wg-singbox.js config()
// for the explicit access/lend/both device roles. It builds a new allowlisted
// object; raw native fields (including service private keys) are never forwarded.
func buildConfig(saved savedExport) (json.RawMessage, error) {
	p, i := saved.Peer, saved.Interface
	if !saved.KeypairValid || p.Enabled != "yes" || i.Enabled != "yes" || !ValidMode(p.Mode) || p.ExitPeer != exitFor(p.Mode) ||
		p.Interface != i.Name || !interfacePattern.MatchString(i.Name) || p.SiteLocal != "" || p.SiteRemote != "" ||
		!matchingKeypair(p.PrivateKey, p.PublicKey) || !validKey(i.PublicKey) || i.PublicKey == strings.Repeat("A", 43)+"=" {
		return nil, ErrSavedConfig
	}
	address, err := peerAddress(p.AllowedIPs)
	if err != nil {
		return nil, err
	}
	endpoint, err := validIPv4(p.ClientEndpoint)
	if err != nil {
		return nil, err
	}
	port, err := boundedInt(i.Port, 1, 65535, -1)
	if err != nil {
		return nil, err
	}
	keep, err := boundedInt(p.Keepalive, 0, 65535, 25)
	if err != nil || (p.Mode == "lend" && keep == 0) {
		return nil, ErrSavedConfig
	}
	mtu, err := boundedInt(i.MTU, 576, 9000, 1360)
	if err != nil {
		return nil, err
	}
	if mtu > 1360 {
		mtu = 1360
	}
	remote := map[string]any{
		"address": endpoint, "port": port, "public_key": i.PublicKey,
		"allowed_ips": []string{"0.0.0.0/0"}, "persistent_keepalive_interval": keep,
	}
	if p.PresharedKey != "" {
		if !validKey(p.PresharedKey) {
			return nil, ErrSavedConfig
		}
		remote["pre_shared_key"] = p.PresharedKey
	}
	profile := map[string]any{
		"log": map[string]any{"level": "warn"},
		"endpoints": []any{map[string]any{
			"type": "wireguard", "tag": "router-wg", "system": false, "mtu": mtu,
			"address": []string{address}, "private_key": p.PrivateKey, "peers": []any{remote},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "phone-internet"}},
	}
	if p.Mode == "lend" {
		profile["route"] = map[string]any{
			"auto_detect_interface": true,
			"rules": []any{
				map[string]any{"ip_version": 6, "action": "reject"},
				map[string]any{"inbound": "router-wg", "action": "route", "outbound": "phone-internet"},
			},
			"final": "phone-internet",
		}
	} else {
		dnsList := strings.FieldsFunc(strings.TrimSpace(p.ClientDNS), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' })
		dns := ""
		if len(dnsList) > 0 {
			dns = dnsList[0]
		} else {
			dns, err = interfaceAddress(i.Address)
			if err != nil {
				return nil, err
			}
		}
		dns, err = validIPv4(dns)
		if err != nil {
			return nil, err
		}
		tun := ""
		for _, candidate := range []string{"198.18.0.1/30", "198.18.0.5/30", "198.18.0.9/30", "198.18.0.13/30"} {
			prefix, _ := netip.ParsePrefix(candidate)
			conflict := false
			for _, occupied := range []string{strings.TrimSuffix(address, "/32"), dns, endpoint} {
				ip, _ := netip.ParseAddr(occupied)
				if prefix.Contains(ip) {
					conflict = true
					break
				}
			}
			if !conflict {
				tun = candidate
				break
			}
		}
		if tun == "" {
			return nil, ErrSavedConfig
		}
		profile["inbounds"] = []any{map[string]any{
			"type": "tun", "tag": "phone-tun", "mtu": 4064,
			"address": []string{tun, "fdfe:dcba:9876::1/126"}, "auto_route": true, "stack": "gvisor",
			"route_exclude_address": []string{endpoint + "/32"},
		}}
		profile["dns"] = map[string]any{
			"servers":  []any{map[string]any{"type": "udp", "tag": "router-dns", "server": dns, "detour": "router-wg"}},
			"strategy": "ipv4_only", "final": "router-dns",
		}
		direction := map[string]any{"inbound": "router-wg", "action": "reject"}
		if p.Mode == "both" {
			direction = map[string]any{"inbound": "router-wg", "action": "route", "outbound": "phone-internet"}
		}
		profile["route"] = map[string]any{
			"auto_detect_interface": true,
			"rules": []any{
				map[string]any{"inbound": "phone-tun", "port": 53, "action": "hijack-dns"},
				map[string]any{"ip_version": 6, "action": "reject"}, direction,
			},
			"final": "router-wg", "default_domain_resolver": "router-dns",
		}
	}
	return json.Marshal(profile)
}
