package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"golang.org/x/sys/windows"
)

func TestWindowsProcessRouting(t *testing.T) {
	dir := t.TempDir()
	root := copyTestProcess(t, dir, "selected.exe")
	other := copyTestProcess(t, dir, "unrelated.exe")
	child := copyTestProcess(t, dir, "child.exe")
	parentRule := applicationRule{Policy: policy{Action: "proxy-alpha"}, Children: true}

	for _, test := range []struct {
		name, parent, network, want string
		rules                       map[string]applicationRule
	}{
		{"TCP grandchild", root, "tcp4", "proxy-alpha", map[string]applicationRule{root: parentRule}},
		{"UDP grandchild", root, "udp4", "proxy-alpha", map[string]applicationRule{root: parentRule}},
		{"same exe from unrelated process", other, "tcp4", directTag, map[string]applicationRule{root: parentRule}},
		{"explicit child wins", root, "tcp4", blockTag, map[string]applicationRule{root: parentRule, child: {Policy: policy{Action: blockTag}}}},
		{"inheritance off", root, "tcp4", directTag, map[string]applicationRule{root: {Policy: parentRule.Policy}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			policies := map[string]applicationRule{"": {Policy: policy{Action: directTag}}}
			for path, rule := range test.rules {
				policies[normalizePath(path)] = rule
			}
			// This fixture also knows the policy of the test process that
			// launched the unrelated branch.
			testExe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			policies[normalizePath(testExe)] = applicationRule{Policy: policy{Action: directTag}, Children: true}
			searcher, err := newRoutingSearcher(policies, "")
			if err != nil {
				t.Fatal(err)
			}
			defer searcher.Close()
			if test.network == "udp4" {
				listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				if deadline, ok := ctx.Deadline(); ok {
					listener.SetDeadline(deadline)
				}
				cmd := launchHelper(t, ctx, test.parent, child, test.network, listener.LocalAddr().String())
				defer cmd.Wait()
				var buf [1]byte
				_, remote, err := listener.ReadFromUDPAddrPort(buf[:])
				if err != nil {
					t.Fatal(err)
				}
				info, err := searcher.FindProcessInfo(ctx, "udp", remote, listener.LocalAddr().(*net.UDPAddr).AddrPort())
				checkRoute(t, test.want, info, err)
				_, _ = listener.WriteToUDPAddrPort(buf[:], remote)
				return
			}
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if deadline, ok := ctx.Deadline(); ok {
				listener.SetDeadline(deadline)
			}
			cmd := launchHelper(t, ctx, test.parent, child, test.network, listener.Addr().String())
			defer cmd.Wait()
			conn, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			info, err := searcher.FindProcessInfo(ctx, "tcp", conn.RemoteAddr().(*net.TCPAddr).AddrPort(), conn.LocalAddr().(*net.TCPAddr).AddrPort())
			checkRoute(t, test.want, info, err)
			source := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
			if _, err := socketOwner("tcp", source, netip.MustParseAddrPort("192.0.2.1:80")); err == nil {
				t.Fatal("wrong remote endpoint matched the TCP owner")
			}
		})
	}
}

func checkRoute(t *testing.T, want string, info *adapter.ConnectionOwner, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if got := info.UserName; got != want {
		t.Fatalf("route = %q, want %q", got, want)
	}
}

func TestETWRetainsExitedParent(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("real-time Windows process tracing requires elevation")
	}
	dir := t.TempDir()
	parent := copyTestProcess(t, dir, "selected.exe")
	child := copyTestProcess(t, dir, "child.exe")
	policies := map[string]applicationRule{
		"":                    {Policy: policy{Action: directTag}},
		normalizePath(parent): {Policy: policy{Action: "proxy-alpha"}, Children: true},
	}
	searcher, err := newRoutingSearcher(policies, fmt.Sprintf("ProxyRey-QA-ETW-%d", os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer searcher.Close()

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(10 * time.Second)
	listener.SetDeadline(deadline)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	gate := filepath.Join(dir, "connect")
	cmd := exec.CommandContext(ctx, parent, "-test.run=^TestProcessHelper$")
	cmd.Env = append(os.Environ(), "PROXYREY_TEST_CHILD="+child, "PROXYREY_TEST_NETWORK=tcp4",
		"PROXYREY_TEST_ADDRESS="+listener.Addr().String(), "PROXYREY_TEST_WAIT_GATE="+gate)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	for {
		searcher.mu.Lock()
		exitedParent := searcher.nodes[uint32(cmd.Process.Pid)]
		recorded := exitedParent != nil && !exitedParent.exited.IsZero()
		searcher.mu.Unlock()
		if recorded {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("ETW did not report the short-lived parent before the deadline")
		case <-time.After(25 * time.Millisecond):
		}
	}
	if err := os.WriteFile(gate, nil, 0600); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	info, err := searcher.FindProcessInfo(ctx, "tcp", conn.RemoteAddr().(*net.TCPAddr).AddrPort(), conn.LocalAddr().(*net.TCPAddr).AddrPort())
	checkRoute(t, "proxy-alpha", info, err)
}

func copyTestProcess(t *testing.T, dir, file string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	from, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	path := filepath.Join(dir, file)
	to, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(to, from)
	if err := errors.Join(copyErr, to.Close()); err != nil {
		t.Fatal(err)
	}
	return path
}

func launchHelper(t *testing.T, ctx context.Context, parent, child, network, address string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(ctx, parent, "-test.run=^TestProcessHelper$")
	cmd.Env = append(os.Environ(), "PROXYREY_TEST_CHILD="+child, "PROXYREY_TEST_NETWORK="+network, "PROXYREY_TEST_ADDRESS="+address)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func TestProcessHelper(t *testing.T) {
	address := os.Getenv("PROXYREY_TEST_ADDRESS")
	if address == "" {
		return
	}
	if child := os.Getenv("PROXYREY_TEST_CHILD"); child != "" {
		cmd := exec.Command(child, "-test.run=^TestProcessHelper$")
		cmd.Env = append(os.Environ(), "PROXYREY_TEST_CHILD=")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if os.Getenv("PROXYREY_TEST_WAIT_GATE") != "" {
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Process.Release()
			return
		}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return
	}
	if expected := os.Getenv("PROXYREY_TEST_HTTP_EXPECT"); expected != "" {
		client := &http.Client{Transport: &http.Transport{}, Timeout: 7 * time.Second}
		response, err := client.Get("http://" + address + "/child")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || string(body) != expected {
			t.Fatalf("unexpected test HTTP response: %q, %v", body, err)
		}
		return
	}
	if expected := os.Getenv("PROXYREY_TEST_DNS"); expected != "" {
		query := new(dns.Msg)
		query.SetQuestion("proxyrey.test.", dns.TypeA)
		client := dns.Client{Net: "udp", Timeout: 2 * time.Second}
		reply, _, err := client.Exchange(query, address)
		if expected == "block" {
			if err == nil {
				t.Fatalf("blocked process received a DNS reply: %v", reply.Rcode)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Answer) != 1 {
			t.Fatalf("unexpected DNS answers: %v", reply.Answer)
		}
		answer, ok := reply.Answer[0].(*dns.A)
		if !ok || answer.A.String() != "192.0.2.77" {
			t.Fatalf("unexpected DNS answer: %v", answer)
		}
		return
	}
	if gate := os.Getenv("PROXYREY_TEST_WAIT_GATE"); gate != "" {
		deadline := time.Now().Add(12 * time.Second)
		for {
			if _, err := os.Stat(gate); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("test parent did not release the connection gate")
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	network := os.Getenv("PROXYREY_TEST_NETWORK")
	conn, err := net.DialTimeout(network, address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	var buffer [1]byte
	if network == "udp4" {
		_, _ = conn.Write(buffer[:])
	}
	_, _ = conn.Read(buffer[:])
}
