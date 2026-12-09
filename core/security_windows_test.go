package main

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/include"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestIncompleteAncestry(t *testing.T) {
	const selected = `c:\apps\selected.exe`
	s := routingSearcher{inherit: true, defaultTag: directTag, rules: map[string]applicationRule{
		selected: {Policy: policy{Action: "proxy-a"}, Children: true},
	}}
	child := processNode{path: `c:\apps\child.exe`, parentID: 10, parentKnown: true}
	if got := s.pickRoute(&child, false); got != blockTag {
		t.Fatal("missing parent:", got)
	}
	child.parent = &processNode{path: selected}
	if got := s.pickRoute(&child, false); got != "proxy-a" {
		t.Fatal("known ancestor:", got)
	}
	child.parent = &processNode{parent: child.parent}
	if got := s.pickRoute(&child, false); got != blockTag {
		t.Fatal("unnamed intermediate process:", got)
	}
	child.parent = &processNode{path: `c:\apps\other.exe`, parentKnown: true, parentID: 4}
	if got := s.pickRoute(&child, false); got != directTag {
		t.Fatal("verified unrelated chain:", got)
	}
	child.parent.parentKnown = false
	child.parent.parentID = 0
	if got := s.pickRoute(&child, false); got != blockTag {
		t.Fatal("unknown root:", got)
	}
	if got := s.pickRoute(&child, true); got != systemDNSTag {
		t.Fatal("Windows shared resolver:", got)
	}
	s.rules[child.path] = applicationRule{Policy: policy{Action: blockTag}}
	if got := s.pickRoute(&child, true); got != blockTag {
		t.Fatal("explicit DNS block:", got)
	}
}

func TestDesktopShellWithExitedLauncherUsesDefault(t *testing.T) {
	shell := &processNode{path: `c:\windows\explorer.exe`, parentKnown: true, parentID: 10, parent: &processNode{exited: time.Now()}}
	child := &processNode{path: `c:\apps\browser.exe`, parent: shell}
	searcher := routingSearcher{inherit: true, desktopRoot: shell, trackingSince: time.Now(), defaultTag: directTag, rules: map[string]applicationRule{}}
	if got := searcher.pickRoute(child, false); got != directTag {
		t.Fatal("shell-launched browser:", got)
	}
	unrelatedShell := *shell
	child.parent = &unrelatedShell
	if got := searcher.pickRoute(child, false); got != blockTag {
		t.Fatal("unverified Explorer process:", got)
	}
	child.parent = shell
	searcher.rules[shell.path] = applicationRule{Policy: policy{Action: "proxy-a"}, Children: true}
	if got := searcher.pickRoute(child, false); got != "proxy-a" {
		t.Fatal("explicit shell rule:", got)
	}
	delete(searcher.rules, shell.path)
	shell.parent.path = `c:\apps\known-launcher.exe`
	searcher.rules[shell.parent.path] = applicationRule{Policy: policy{Action: blockTag}, Children: true}
	if got := searcher.pickRoute(child, false); got != blockTag {
		t.Fatal("recovered launcher rule:", got)
	}
}

func TestDesktopRoutingAfterEarlyLogon(t *testing.T) {
	now := time.Now()
	s := routingSearcher{inherit: true, defaultTag: directTag, trackingSince: now, systemDir: `c:\windows\system32`,
		nodes: map[uint32]*processNode{}, rules: map[string]applicationRule{}}
	// Windows reused the original session launcher's PID after it started winlogon.
	s.nodes[17] = &processNode{born: now.Add(time.Second)}
	winlogon := &processNode{path: s.systemDir + `\winlogon.exe`, born: now.Add(-time.Minute), parentKnown: true, parentID: 17}
	userinit := &processNode{path: s.systemDir + `\userinit.exe`, parent: winlogon}
	shell := &processNode{path: `c:\windows\explorer.exe`, parent: userinit}
	chrome := &processNode{path: `c:\apps\chrome.exe`, parent: shell}
	service := &processNode{path: chrome.path, parent: chrome}
	assert := func(want string) {
		t.Helper()
		if got := s.pickRoute(service, false); got != want {
			t.Fatalf("Chrome network process route = %q, want %q", got, want)
		}
	}
	assert(blockTag) // A process named explorer.exe is insufficient.
	s.desktopRoot = shell
	assert(directTag)
	userinit.exited = now.Add(time.Second)
	assert(directTag)
	s.rules[winlogon.path] = applicationRule{Policy: policy{Action: "proxy-a"}, Children: true}
	assert("proxy-a")
	s.rules[chrome.path] = applicationRule{Policy: policy{Action: blockTag}}
	assert(blockTag)
	delete(s.rules, chrome.path)
	delete(s.rules, winlogon.path)
	s.defaultTag = "proxy-b"
	assert("proxy-b")
	userinit.path = `c:\other\userinit.exe`
	assert(blockTag)
	// No unidentified launcher is trusted for a new shell started during tracking.
	shell.born, shell.parent, shell.parentID, shell.parentKnown = now.Add(time.Second), nil, 17, true
	assert(blockTag)
}

func TestDesktopLauncherExitsDuringSession(t *testing.T) {
	now := time.Now()
	// Use a real live PID so an empty image name alone cannot prove exit.
	launcher := &processNode{}
	shell := &processNode{path: `c:\windows\explorer.exe`, parentKnown: true,
		born: now, parentID: uint32(os.Getpid()), parent: launcher}
	s := routingSearcher{inherit: true, desktopRoot: shell, trackingSince: now.Add(time.Second), defaultTag: directTag}
	browser := &processNode{path: `c:\apps\chrome.exe`, parent: shell}
	if got := s.pickRoute(browser, false); got != blockTag {
		t.Fatal("unidentified live parent:", got)
	}
	launcher.exited = now.Add(2 * time.Second)
	if got := s.pickRoute(browser, false); got != directTag {
		t.Fatal("launcher exited after core startup:", got)
	}
}

func TestPackageRulesSurviveVersionChange(t *testing.T) {
	if windowsAppsRoot == "" {
		t.Fatal("WindowsApps root not resolved")
	}
	old := windowsAppsRoot + `sample.app_1.2.3.4_x64__publisher\app\tool.exe`
	newPath := strings.Replace(old, "1.2.3.4", "2.0.0.0", 1)
	cfg := settings{Default: policy{Action: directTag}, Rules: []applicationRule{
		{Path: old, Policy: policy{Action: blockTag}, Children: true},
	}}
	_, rules, err := cfg.configuration("run", true)
	if err != nil {
		t.Fatal(err)
	}
	s := routingSearcher{rules: rules, defaultTag: directTag, inherit: true}
	for _, path := range []string{old, newPath} {
		child := &processNode{path: `c:\apps\child.exe`, parent: &processNode{path: path}}
		if got := s.pickRoute(child, false); got != blockTag {
			t.Fatal(got)
		}
		rule, ok := s.ruleFor(path)
		if !ok || !rule.Children {
			t.Fatal("missing version-independent rule:", path)
		}
	}
	for _, name := range []string{strings.Replace(newPath, "publisher", "another", 1), strings.Replace(newPath, "tool.exe", "other.exe", 1), `c:\temp\tool.exe`} {
		if _, ok := s.ruleFor(name); ok {
			t.Fatal("unrelated package matched:", name)
		}
	}
	cfg.Rules[0].Policy.Action = directTag
	_, s.rules, err = cfg.configuration("run", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.ruleFor(newPath); ok {
		t.Fatal("direct permission was widened")
	}
}

func TestProbeAndSocketOwnerIdentity(t *testing.T) {
	now := time.Now()
	s := routingSearcher{self: `c:\proxyrey\proxyrey.core.exe`, guiPID: 20, guiBorn: now}
	node := &processNode{path: s.self, parentID: 20, parent: &processNode{born: now}}
	if !s.isDesktopProbe(node) {
		t.Fatal("desktop probe not recognized")
	}
	node.parent.born = now.Add(time.Second)
	if s.isDesktopProbe(node) {
		t.Fatal("reused parent PID was trusted")
	}
	node.parentID = 19
	node.parent.born = now
	if s.isDesktopProbe(node) {
		t.Fatal("unrelated process received probe exemption")
	}

	for _, tc := range []struct {
		owners []uint32
		want   uint32
	}{
		{nil, 0}, {[]uint32{0, 7}, 0}, {[]uint32{7, 7}, 7}, {[]uint32{7, 8, 7}, 0},
	} {
		var m ownerMatch
		for _, id := range tc.owners {
			m.add(id)
		}
		got, err := m.result()
		if got != tc.want || (err != nil) != (tc.want == 0) {
			t.Fatal(tc.owners, got, err)
		}
	}
}

type changingOwner struct {
	tag   string
	calls int
}

func (s *changingOwner) FindProcessInfo(context.Context, string, netip.AddrPort, netip.AddrPort) (*adapter.ConnectionOwner, error) {
	s.calls++
	if s.tag == "" {
		return nil, process.ErrNotFound
	}
	return &adapter.ConnectionOwner{UserName: s.tag, UserId: -1}, nil
}
func (*changingOwner) Close() error { return nil }
func (*changingOwner) ResetCache()  {}

func TestRouterRechecksDNSOwner(t *testing.T) {
	s := settings{Default: policy{Action: directTag}}
	raw, _, err := s.configuration("run", true)
	if err != nil {
		t.Fatal(err)
	}
	dns := raw["inbounds"].([]object)[0]["dns_address"].([]string)
	if len(dns) != 2 {
		t.Fatal("missing explicit adapter DNS addresses", dns)
	}
	delete(raw, "inbounds")
	raw["route"].(object)["auto_detect_interface"] = false
	ctx := include.Context(service.ContextWithDefaultRegistry(context.Background()))
	owner := &changingOwner{}
	service.MustRegister[process.Searcher](ctx, owner)
	box, err := newBox(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	if err := box.Start(); err != nil {
		t.Fatal(err)
	}
	metadata := adapter.InboundContext{Inbound: "tun", InboundType: "tun", Network: "udp",
		Source: M.ParseSocksaddr("127.0.0.1:53123"), Destination: M.ParseSocksaddr("172.31.253.2:53")}
	for _, tc := range []struct {
		tag  string
		want adapter.PreMatchAction
	}{
		{directTag, adapter.PreMatchHijackDNS}, {blockTag, adapter.PreMatchReject},
		{"", adapter.PreMatchReject}, {systemDNSTag, adapter.PreMatchHijackDNS},
	} {
		owner.tag = tc.tag
		if got := box.Router().PreMatch(metadata, nil).Action; got != tc.want {
			t.Fatalf("%q: got %v, want %v", tc.tag, got, tc.want)
		}
	}
	if owner.calls != 4 {
		t.Fatal("cached owner decision", owner.calls)
	}
}
