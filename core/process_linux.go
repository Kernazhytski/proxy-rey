package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"golang.org/x/sys/unix"
)

const systemDNSTag = "system-dns"
const rulePathError = "выберите исполняемый файл с полным путём"

func validRulePath(path string) bool { return filepath.IsAbs(path) && path != "/" }
func packageRuleKey(string) string   { return "" }

func waitForTunnelRoutes(context.Context, bool) error { return nil }

func normalizePath(path string) string {
	if path == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return filepath.Clean(path)
}

func ipv6Disabled() bool {
	for _, path := range []string{"all", "default"} {
		value, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + path + "/disable_ipv6")
		if err != nil || strings.TrimSpace(string(value)) == "1" {
			return true
		}
	}
	return false
}

func acquireSession() (func(), error) {
	fd, err := unix.Open("/run/proxyrey.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("туннель уже используется: %w", err)
	}
	return func() { unix.Close(fd) }, nil
}

type socketResolver interface {
	process.Searcher
	SocketIdentity(string, netip.AddrPort, netip.AddrPort) (uint32, uint32, error)
}

type routingSearcher struct {
	socketResolver
	rules  map[string]applicationRule
	scopes map[string]string
}

func newRoutingSearcher(rules map[string]applicationRule, _ string) (*routingSearcher, error) {
	resolver, err := process.NewSearcher(process.Config{})
	if err != nil {
		return nil, err
	}
	r, ok := resolver.(socketResolver)
	if !ok {
		resolver.Close()
		return nil, errors.New("сборка движка не поддерживает правила для Linux")
	}
	s := &routingSearcher{socketResolver: r, rules: rules, scopes: make(map[string]string)}
	for path, rule := range rules {
		if path != "" && rule.Children {
			digest := sha256.Sum256([]byte(path))
			s.scopes[fmt.Sprintf("proxyrey-%x", digest[:12])] = rule.Policy.Action
		}
	}
	return s, nil
}

type procStat struct{ parent, birth uint64 }

func readStat(dir string) (procStat, error) {
	data, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return procStat{}, err
	}
	end := strings.LastIndexByte(string(data), ')')
	if end == -1 {
		return procStat{}, process.ErrNotFound
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 20 {
		return procStat{}, process.ErrNotFound
	}
	parent, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return procStat{}, err
	}
	birth, err := strconv.ParseUint(fields[19], 10, 64)
	return procStat{parent, birth}, err
}

func (s *routingSearcher) scopeRoute(dir string) string {
	data, _ := os.ReadFile(filepath.Join(dir, "cgroup"))
	for _, line := range strings.Split(string(data), "\n") {
		path, ok := strings.CutPrefix(line, "0::/")
		if !ok {
			continue
		}
		for _, part := range strings.Split(path, "/") {
			name, ok := strings.CutSuffix(part, ".scope")
			if !ok {
				continue
			}
			key, run, ok := strings.Cut(strings.TrimPrefix(name, "proxyrey-"), "-")
			if ok && strings.HasPrefix(name, "proxyrey-") && len(run) == 32 {
				if tag, ok := s.scopes["proxyrey-"+key]; ok {
					return tag
				}
			}
		}
	}
	return ""
}

func (s *routingSearcher) routePID(pid int, dest netip.AddrPort) (string, string, error) {
	var own, scope string
	var younger uint64
	for depth := 0; pid > 0 && depth < 256; depth++ {
		dir := filepath.Join("/proc", strconv.Itoa(pid))
		st, err := readStat(dir)
		if err != nil || (depth > 0 && st.birth > younger) {
			return own, "", process.ErrNotFound
		}
		path, err := os.Readlink(dir + "/exe")
		if err != nil {
			return own, "", err
		}
		path = strings.TrimSuffix(path, " (deleted)")
		if again, err := readStat(dir); err != nil || st != again {
			return own, "", process.ErrNotFound
		}
		if depth == 0 {
			own = path
		}
		if rule, ok := s.rules[path]; ok && (depth == 0 || rule.Children) {
			return own, rule.Policy.Action, nil
		}
		if depth == 0 {
			if pid == os.Getpid() {
				return own, directTag, nil
			}
			if dest.Port() == 53 && (path == "/usr/lib/systemd/systemd-resolved" || path == "/lib/systemd/systemd-resolved") {
				return own, systemDNSTag, nil
			}
			if len(s.scopes) == 0 {
				break
			}
			scope = s.scopeRoute(dir)
		}
		if pid == 1 || st.parent == 0 {
			break
		}
		pid = int(st.parent)
		younger = st.birth
	}
	if scope != "" {
		return own, scope, nil
	}
	return own, s.rules[""].Policy.Action, nil
}

// Match the kernel's socket inode against open file descriptors. If workers
// share a socket, accept it only when all observed owners agree on the route.
func (s *routingSearcher) FindProcessInfo(ctx context.Context, network string, src, dst netip.AddrPort) (*adapter.ConnectionOwner, error) {
	inode, _, err := s.SocketIdentity(network, src, dst)
	if err != nil || inode == 0 {
		return nil, process.ErrNotFound
	}
	target := fmt.Sprintf("socket:[%d]", inode)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var found *adapter.ConnectionOwner
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dir := "/proc/" + entry.Name() + "/fd/"
		fds, _ := os.ReadDir(dir)
		for _, fd := range fds {
			name := dir + fd.Name()
			if link, _ := os.Readlink(name); link != target {
				continue
			}
			path, tag, err := s.routePID(pid, dst)
			if err != nil {
				return nil, err
			}
			if link, _ := os.Readlink(name); link != target {
				return nil, process.ErrNotFound
			}
			if found != nil && found.UserName != tag {
				return nil, process.ErrNotFound
			}
			found = &adapter.ConnectionOwner{ProcessID: uint32(pid), ProcessPath: path, UserName: tag, UserId: -1}
			break
		}
	}
	if found == nil {
		return nil, process.ErrNotFound
	}
	return found, nil
}
