package main

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/include"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestHTTPProxyForwardsLocalRequest(t *testing.T) {
	var requests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write([]byte("through the relay"))
	}))
	defer target.Close()
	targetAddress := target.Listener.Addr().String()
	relayed := make(chan string, 1)
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != targetAddress {
			http.Error(w, "unexpected target", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")) {
			http.Error(w, "authentication required", http.StatusProxyAuthRequired)
			return
		}
		upstream, err := net.Dial("tcp", targetAddress)
		if err != nil {
			http.Error(w, "cannot connect", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		downstream, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer downstream.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buf.Flush()
		go func() { _, _ = io.Copy(upstream, buf) }()
		relayed <- r.Host
		_, _ = io.Copy(downstream, upstream)
	}))
	defer relay.Close()
	addr := relay.Listener.Addr().(*net.TCPAddr)
	p := profile{ID: "test", Name: "local", Type: "http", Host: addr.IP.String(), Port: addr.Port, Username: "alice", Password: "secret"}
	s := settings{Profiles: []profile{p}, Default: policy{Action: "proxy", ProxyID: p.ID}}
	raw, _, err := s.configuration("run", true)
	if err != nil {
		t.Fatal(err)
	}
	ctx := include.Context(service.ContextWithDefaultRegistry(context.Background()))
	service.MustRegister[process.Searcher](ctx, fixtureSearcher{user: proxyTag(p.ID)})
	// Exercise the real router and outbounds with local test sockets and no
	// virtual adapter or changes to the host's default routes.
	delete(raw, "inbounds")
	raw["route"].(object)["auto_detect_interface"] = false
	core, err := newBox(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			client, incoming := net.Pipe()
			go core.Router().RouteConnectionEx(ctx, incoming, adapter.InboundContext{
				Inbound: "tun", InboundType: "tun", Source: M.ParseSocksaddr("127.0.0.1:53641"),
				Destination: M.ParseSocksaddr(address),
			}, func(error) {})
			return client, nil
		},
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "through the relay" {
		t.Fatalf("body = %q, err = %v", body, err)
	}
	select {
	case <-relayed:
	default:
		t.Fatal("request did not traverse CONNECT relay")
	}
	relay.Close()
	if response, err := client.Get(target.URL); err == nil {
		response.Body.Close()
		t.Fatal("request succeeded after the relay stopped")
	}
	if requests.Load() != 1 {
		t.Fatal("a request reached the target after relay shutdown")
	}
}

type fixtureSearcher struct{ user string }

func (s fixtureSearcher) FindProcessInfo(context.Context, string, netip.AddrPort, netip.AddrPort) (*adapter.ConnectionOwner, error) {
	return &adapter.ConnectionOwner{UserName: s.user, UserId: -1}, nil
}

func (s fixtureSearcher) ResetCache()  {}
func (s fixtureSearcher) Close() error { return nil }

func TestImportConfigurations(t *testing.T) {
	links := []string{
		"socks5://u:p@localhost:1080",
		"https://u:p@localhost:8443",
		"ss://YWVzLTEyOC1nY206c2VjcmV0@localhost:8388",
		"ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:secret@localhost:8388")),
		"trojan://secret@localhost:443?sni=example.com",
		"vless://11111111-2222-4333-8444-555555555555@localhost:443?security=tls&type=ws&path=%2Fa&host=example.com",
	}
	for _, link := range links {
		p := profile{ID: "test", Name: "fixture", Link: link}
		s := settings{Profiles: []profile{p}, TestProxy: p.ID}
		if err := run("inspect", nil, s); err != nil {
			t.Fatal(err)
		}
	}
}
