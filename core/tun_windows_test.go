package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing/service"
	"golang.org/x/sys/windows"
)

func TestWindowsTunnelRouteConfiguration(t *testing.T) {
	cfg := settings{Default: policy{Action: directTag}}
	for _, tc := range []struct {
		ipv6 bool
		want []string
	}{
		{false, []string{"0.0.0.0/1", "128.0.0.0/1"}},
		{true, []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}},
	} {
		config, _, err := cfg.configuration("run", tc.ipv6)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := config["inbounds"].([]object)[0]["route_address"].([]string)
		if !slices.Equal(got, tc.want) {
			t.Errorf("IPv6 enabled=%t: route prefixes %v, want %v", tc.ipv6, got, tc.want)
		}
	}
}

func TestIPv4TunRoutesChildThroughSOCKS(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("Wintun requires elevation")
	}
	if !windowsIPv6Disabled() {
		t.Skip("this integration test targets Windows with IPv6 disabled")
	}

	const marker = "ProxyRey test reached SOCKS5"
	target := netip.MustParseAddrPort("198.51.100.55:8080")
	relay, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	deadline := time.Now().Add(14 * time.Second)
	relay.SetDeadline(deadline)
	relayed := make(chan error, 1)
	go func() { relayed <- serveSOCKSFixture(relay, target, deadline, marker) }()

	dir := t.TempDir()
	parent := copyTestProcess(t, dir, "parent.exe")
	child := copyTestProcess(t, dir, "child.exe")
	blocked := copyTestProcess(t, dir, "blocked.exe")
	s := settings{
		Profiles: []profile{{ID: "test", Name: "local", Type: "socks5", Host: "127.0.0.1",
			Port: relay.Addr().(*net.TCPAddr).Port}},
		Default:      policy{Action: blockTag},
		DefaultProxy: "test",
		Rules: []applicationRule{
			{Path: parent, Policy: policy{Action: "proxy"}, Children: true},
			{Path: blocked, Policy: policy{Action: blockTag}},
		},
	}
	raw, rules, err := s.configuration("run", !windowsIPv6Disabled())
	if err != nil {
		t.Fatal(err)
	}
	inbound := raw["inbounds"].([]object)[0]
	if addresses := inbound["address"].([]string); len(addresses) != 1 {
		t.Fatalf("unexpected TUN addresses: %v", addresses)
	}
	// Scope this real adapter test to a documentation address. Use the
	// running system's default routes and DNS for all other destinations.
	inbound["interface_name"] = "ProxyRey-QA"
	inbound["address"] = []string{"198.18.166.1/30"}
	delete(inbound, "dns_address")
	inbound["route_address"] = []string{target.Addr().String() + "/32"}
	inbound["strict_route"] = false
	inbound["dns_mode"] = "disabled"
	// Answer only the fixture name locally; the machine keeps its normal DNS.
	raw["dns"] = object{"servers": []object{
		{"type": "hosts", "tag": "bootstrap", "predefined": object{"proxyrey.test": "192.0.2.77"}},
	}, "final": "bootstrap"}
	// A live production tunnel reserves port 53 on other interfaces.
	// Keep the isolated fixture off the system DNS port.
	const fixtureDNSPort = 10053
	for _, rule := range raw["route"].(object)["rules"].([]object) {
		if rule["action"] == "hijack-dns" {
			rule["port"] = fixtureDNSPort
		}
	}

	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	ctx = include.Context(service.ContextWithDefaultRegistry(ctx))
	searcher, err := newRoutingSearcher(rules, fmt.Sprintf("ProxyRey-QA-TUN-%d", os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer searcher.Close()
	service.MustRegister[process.Searcher](ctx, searcher)
	instance, err := newBox(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err := instance.Start(); err != nil {
		t.Fatalf("could not start real IPv4 Wintun: %v", err)
	}
	t.Log("real IPv4 Wintun started with the scoped route")

	cmd := exec.CommandContext(ctx, parent, "-test.run=^TestProcessHelper$")
	cmd.Env = append(os.Environ(), "PROXYREY_TEST_CHILD="+child,
		"PROXYREY_TEST_ADDRESS="+target.String(), "PROXYREY_TEST_HTTP_EXPECT="+marker)
	if result, err := cmd.CombinedOutput(); err != nil {
		select {
		case relayErr := <-relayed:
			t.Logf("SOCKS5 relay result: %v", relayErr)
		default:
		}
		t.Fatalf("child HTTP request failed: %v\n%s", err, result)
	}
	select {
	case err := <-relayed:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("SOCKS5 relay did not receive the request")
	}
	for _, test := range []struct{ child, want string }{{child, "allow"}, {blocked, "block"}} {
		cmd := exec.CommandContext(ctx, parent, "-test.run=^TestProcessHelper$")
		cmd.Env = append(os.Environ(), "PROXYREY_TEST_CHILD="+test.child, "PROXYREY_TEST_DNS="+test.want,
			"PROXYREY_TEST_ADDRESS="+netip.AddrPortFrom(target.Addr(), fixtureDNSPort).String())
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("TUN DNS %s: %v\n%s", test.want, err, output)
		}
	}
	t.Log("scoped Wintun DNS answered for the permitted child and denied the blocked child")
}

func serveSOCKSFixture(relay *net.TCPListener, target netip.AddrPort, deadline time.Time, marker string) error {
	conn, err := relay.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	hello := make([]byte, 3)
	if _, err := io.ReadFull(conn, hello); err != nil {
		return err
	}
	if hello[0] != 5 || hello[1] != 1 || hello[2] != 0 {
		return fmt.Errorf("unexpected SOCKS5 greeting %v", hello)
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return err
	}
	request := make([]byte, 10)
	if _, err := io.ReadFull(conn, request); err != nil {
		return err
	}
	dest := netip.AddrPortFrom(netip.AddrFrom4([4]byte(request[4:8])), uint16(request[8])<<8|uint16(request[9]))
	if request[0] != 5 || request[1] != 1 || request[3] != 1 || dest != target {
		return fmt.Errorf("unexpected SOCKS5 destination %v", request)
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return err
	}
	get, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return err
	}
	get.Body.Close()
	if get.Method != http.MethodGet || get.URL.Path != "/child" {
		return fmt.Errorf("unexpected HTTP request: %s %s", get.Method, get.URL.Path)
	}
	_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(marker), marker)
	return err
}
