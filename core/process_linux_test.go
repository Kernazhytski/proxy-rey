package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLinuxSocketOwner(t *testing.T) {
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	dst := local.LocalAddr().(*net.UDPAddr).AddrPort()
	conn, err := net.DialUDP("udp4", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rules := map[string]applicationRule{"": {Policy: policy{Action: directTag}}, self: {Policy: policy{Action: blockTag}}}
	s, err := newRoutingSearcher(rules, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	owner, err := s.FindProcessInfo(context.Background(), "udp", conn.LocalAddr().(*net.UDPAddr).AddrPort(), dst)
	if err != nil || owner.UserName != blockTag || owner.ProcessID != uint32(os.Getpid()) {
		t.Fatalf("socket owner: %+v, %v", owner, err)
	}
}

func TestLinuxScopeLookup(t *testing.T) {
	dir := t.TempDir()
	data := "0::/user.slice/user-1000.slice/proxyrey-abcdef-0123456789abcdef0123456789abcdef.scope/workers\n"
	if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	s := routingSearcher{scopes: map[string]string{"proxyrey-abcdef": "proxy-one"}}
	if got := s.scopeRoute(dir); got != "proxy-one" {
		t.Fatalf("scope route %q", got)
	}
}

func TestLinuxChildRoutes(t *testing.T) {
	child := exec.Command("/bin/sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		child.Process.Kill()
		child.Wait()
	}()
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		children, explicit bool
		want               string
	}{
		{true, false, "proxy-test"},
		{false, false, directTag},
		{true, true, blockTag},
	} {
		rules := map[string]applicationRule{
			"":   {Policy: policy{Action: directTag}},
			self: {Policy: policy{Action: "proxy-test"}, Children: test.children},
		}
		if test.explicit {
			rules[normalizePath("/bin/sleep")] = applicationRule{Policy: policy{Action: blockTag}}
		}
		s, err := newRoutingSearcher(rules, "")
		if err != nil {
			t.Fatal(err)
		}
		_, tag, err := s.routePID(child.Process.Pid, netip.AddrPort{})
		s.Close()
		if err != nil || tag != test.want {
			t.Errorf("children=%t explicit=%t: got %q, %v; want %q", test.children, test.explicit, tag, err, test.want)
		}
	}
}

func TestLinuxPathCase(t *testing.T) {
	if normalizePath("/opt/Example") == normalizePath("/opt/example") {
		t.Fatal("Linux paths must preserve case")
	}
	if validRulePath("relative/path") || !validRulePath("/usr/bin/curl") {
		t.Fatal("unexpected path validation")
	}
}
