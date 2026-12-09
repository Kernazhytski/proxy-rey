package main

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strings"
)

type profile struct {
	ID, Name, Type, Host, Username, Password, Link string
	Port                                           int
}

type policy struct {
	Action, ProxyID string
}

type applicationRule struct {
	Path     string
	Policy   policy
	Children bool
}

type settings struct {
	Profiles     []profile
	Rules        []applicationRule
	Default      policy
	DefaultProxy string
	TestProxy    string
}

type object map[string]any

const (
	directTag  = "direct"
	blockTag   = "block"
	tunnelIPv4 = "172.31.253.1"
	tunnelIPv6 = "fdfe:5052:4559::1"
)

func proxyTag(id string) string { return "proxy-" + id }

func (s settings) configuration(mode string, ipv6 bool) (object, map[string]applicationRule, error) {
	cfg := object{"log": object{"level": "warn"}}
	outbounds := []object{{"type": "direct", "tag": directTag}}
	dnsServers := []object{doh("bootstrap", "")}
	route := object{"auto_detect_interface": mode != "test",
		"default_domain_resolver": object{"server": "bootstrap"}, "final": directTag}
	cfg["route"] = route
	cfg["dns"] = object{"servers": dnsServers, "final": "bootstrap"}

	profiles := make(map[string]profile, len(s.Profiles))
	for _, p := range s.Profiles {
		if p.ID == "" || profiles[p.ID].ID != "" {
			return nil, nil, errors.New("повторяющийся или пустой идентификатор сервера")
		}
		profiles[p.ID] = p
	}
	addProxy := func(id string) error {
		p, ok := profiles[id]
		if !ok {
			return errors.New("выберите сервер для правила «Через прокси»")
		}
		out, err := p.outbound()
		if err != nil {
			return fmt.Errorf("сервер «%s»: %w", p.Name, err)
		}
		outbounds = append(outbounds, out)
		return nil
	}
	if mode == "test" {
		if err := addProxy(s.TestProxy); err != nil {
			return nil, nil, err
		}
		cfg["outbounds"] = outbounds
		return cfg, nil, nil
	}

	resolve := func(p policy) (string, error) {
		switch p.Action {
		case directTag, blockTag:
			return p.Action, nil
		case "proxy":
			if p.ProxyID == "" {
				p.ProxyID = s.DefaultProxy
			}
			if _, ok := profiles[p.ProxyID]; !ok {
				return "", errors.New("выберите сервер для правила «Через прокси»")
			}
			return proxyTag(p.ProxyID), nil
		default:
			return "", errors.New("неизвестное действие правила")
		}
	}
	used := make(map[string]bool)
	tag, err := resolve(s.Default)
	if err != nil {
		return nil, nil, err
	}
	used[tag] = true
	explicit := make(map[string]applicationRule, len(s.Rules))
	for _, rule := range s.Rules {
		path := normalizePath(rule.Path)
		if !validRulePath(path) {
			return nil, nil, errors.New(rulePathError)
		}
		if _, ok := explicit[path]; ok {
			return nil, nil, errors.New("для приложения уже есть правило")
		}
		tag, err := resolve(rule.Policy)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		used[tag] = true
		rule.Policy.Action = tag
		explicit[path] = rule
		if key := packageRuleKey(path); key != "" && tag != directTag {
			if old, ok := explicit[key]; ok && (old.Policy.Action != tag || old.Children != rule.Children) {
				return nil, nil, fmt.Errorf("несовместимые правила для версий пакета %s", filepath.Base(path))
			}
			explicit[key] = rule
		}
	}

	dnsTag := "bootstrap"
	chosenDNSProxy := ""
	for _, p := range s.Profiles {
		if p.ID == s.DefaultProxy && used[proxyTag(p.ID)] {
			chosenDNSProxy = proxyTag(p.ID)
		}
	}
	rules := []object{{"user": blockTag, "action": "reject"}}
	dnsUsers := []string{directTag}
	if len(used) > 1 || !used[blockTag] {
		dnsUsers = append(dnsUsers, systemDNSTag)
	}
	for _, p := range s.Profiles {
		if used[proxyTag(p.ID)] {
			dnsUsers = append(dnsUsers, proxyTag(p.ID))
		}
	}
	rules = append(rules, object{"inbound": "tun", "user": dnsUsers, "port": 53, "action": "hijack-dns"})
	rules = append(rules, object{"user": directTag, "action": "route", "outbound": directTag})
	for _, p := range s.Profiles {
		usedTag := proxyTag(p.ID)
		if !used[usedTag] {
			continue
		}
		if err := addProxy(p.ID); err != nil {
			return nil, nil, err
		}
		rules = append(rules, object{"user": usedTag, "action": "route", "outbound": usedTag})
		if chosenDNSProxy == "" {
			chosenDNSProxy = usedTag
		}
	}
	if chosenDNSProxy != "" {
		dnsTag = "session-dns"
		dnsServers = append(dnsServers, doh(dnsTag, chosenDNSProxy))
	}
	dns := object{"servers": dnsServers, "final": dnsTag}
	addresses := []string{tunnelIPv4 + "/30"}
	dnsAddresses := []string{"172.31.253.2"}
	if ipv6 {
		addresses = append(addresses, tunnelIPv6+"/126")
		dnsAddresses = append(dnsAddresses, "fdfe:5052:4559::2")
	} else {
		dns["strategy"] = "ipv4_only"
	}
	cfg["dns"] = dns
	cfg["outbounds"] = outbounds
	inbound := object{
		"type": "tun", "tag": "tun", "interface_name": "ProxyRey",
		"address": addresses, "dns_address": dnsAddresses,
		"auto_route": true, "strict_route": true, "stack": "gvisor", "mtu": 1500,
	}
	if runtime.GOOS == "windows" {
		// Prefer the tunnel over any default route added by Windows at logon.
		// More specific connected routes, such as the local subnet, still win.
		prefixes := []string{"0.0.0.0/1", "128.0.0.0/1"}
		if ipv6 {
			prefixes = append(prefixes, "::/1", "8000::/1")
		}
		inbound["route_address"] = prefixes
	}
	cfg["inbounds"] = []object{inbound}
	// The OS may not be able to identify a socket. Applying Direct to that
	// socket could silently bypass a rule. The searcher labels known defaults.
	route["rules"] = append(rules, object{"action": "reject"})
	explicit[""] = applicationRule{Policy: policy{Action: tag}}
	return cfg, explicit, nil
}

func doh(tag, detour string) object {
	server := object{
		"type": "https", "tag": tag, "server": "1.1.1.1", "path": "/dns-query",
		"tls": object{"enabled": true, "server_name": "cloudflare-dns.com"},
	}
	if detour != "" {
		server["detour"] = detour
	}
	return server
}

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range strings.ToLower(label) {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}
