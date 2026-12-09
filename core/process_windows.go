package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/0xrawsec/golang-etw/etw"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing/common/winiphlpapi"
	"golang.org/x/sys/windows"
)

type processNode struct {
	born        time.Time
	exited      time.Time
	path        string
	parent      *processNode
	parentID    uint32
	parentKnown bool
	parentGone  bool
}

type routingSearcher struct {
	rules          map[string]applicationRule
	defaultTag     string
	self           string
	guiPID         uint32
	guiBorn        time.Time
	desktopRoot    *processNode
	shellPath      string
	systemDir      string
	trackingSince  time.Time
	nextShellCheck time.Time
	inherit        bool
	mu             sync.Mutex
	nodes          map[uint32]*processNode
	volumes        map[string]string
	stopTrace      func() error
	consumer       *etw.Consumer
	nextPrune      time.Time
	closeOnce      sync.Once
}

func newRoutingSearcher(rules map[string]applicationRule, traceName string) (*routingSearcher, error) {
	if err := winiphlpapi.LoadExtendedTable(); err != nil {
		return nil, err
	}
	s := &routingSearcher{rules: rules, defaultTag: rules[""].Policy.Action, trackingSince: time.Now(),
		nodes: make(map[uint32]*processNode), volumes: volumeNames()}
	if exe, err := os.Executable(); err == nil {
		s.self = normalizePath(exe)
		guiPID := uint32(os.Getppid())
		if gui := s.lookup(guiPID, 0); gui != nil && gui.path == normalizePath(filepath.Join(filepath.Dir(exe), "ProxyRey.exe")) {
			s.guiPID, s.guiBorn = guiPID, gui.born
		}
	}
	for _, rule := range rules {
		if !rule.Children || rule.Policy.Action == s.defaultTag {
			continue
		}
		s.inherit = true
		if dir, err := windows.GetSystemWindowsDirectory(); err == nil {
			s.shellPath = normalizePath(filepath.Join(dir, "explorer.exe"))
		}
		if dir, err := windows.GetSystemDirectory(); err == nil {
			s.systemDir = normalizePath(dir)
		}
		if traceName != "" {
			if err := s.startTrace(traceName); err != nil {
				s.Close()
				return nil, fmt.Errorf("Windows не запустила отслеживание дочерних процессов: %w", err)
			}
			s.seed()
		}
		break
	}
	return s, nil
}

func (s *routingSearcher) FindProcessInfo(_ context.Context, network string, source, destination netip.AddrPort) (*adapter.ConnectionOwner, error) {
	observed := time.Now()
	pid, err := socketOwner(network, source, destination)
	if err != nil {
		return nil, err
	}
	info := &adapter.ConnectionOwner{ProcessID: pid, UserId: -1}
	if pid == 4 {
		info.UserName = s.defaultTag
		return info, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.inherit {
		defer clear(s.nodes)
	}
	node := s.lookup(pid, 0)
	if node == nil || node.born.After(observed) || !filepath.IsAbs(node.path) {
		return nil, process.ErrNotFound
	}
	info.ProcessPath = node.path
	if pid == uint32(os.Getpid()) || s.isDesktopProbe(node) {
		info.UserName = directTag
	} else {
		systemDNS := destination.Port() == 53 && filepath.Base(node.path) == "svchost.exe" && dnsClientOwns(pid)
		info.UserName = s.pickRoute(node, systemDNS)
	}
	return info, nil
}

func (s *routingSearcher) isDesktopProbe(node *processNode) bool {
	return node.path == s.self && s.guiPID != 0 && node.parentID == s.guiPID &&
		node.parent != nil && node.parent.born.Equal(s.guiBorn)
}

func (s *routingSearcher) pickRoute(node *processNode, systemDNS bool) string {
	if rule, ok := s.ruleFor(node.path); ok {
		return rule.Policy.Action
	}
	fallback := s.defaultTag
	uncertain := blockTag
	if systemDNS {
		// Dnscache aggregates requests for every application. Only its DNS
		// sockets may enter the configured session resolver with this label.
		fallback, uncertain = systemDNSTag, systemDNSTag
	}
	if !s.inherit {
		return fallback
	}
	var desktopBoundary *processNode
	for node != nil {
		if !filepath.IsAbs(node.path) {
			return uncertain
		}
		if rule, ok := s.ruleFor(node.path); ok && rule.Children {
			return rule.Policy.Action
		}
		if node.parentKnown && node.parentID <= 4 {
			return fallback
		}
		if s.isInteractiveShell(node) {
			desktopBoundary = s.logonBoundary(node)
		}
		if node == desktopBoundary {
			return fallback
		}
		node = node.parent
	}
	return uncertain
}

// The shell may be created after the core. Verify the actual desktop window
// and process generation when that branch first needs a routing decision.
func (s *routingSearcher) isInteractiveShell(node *processNode) bool {
	if node == s.desktopRoot {
		return true
	}
	if node.path != s.shellPath || time.Now().Before(s.nextShellCheck) {
		return false
	}
	s.nextShellCheck = time.Now().Add(time.Second)
	hwnd := windows.GetShellWindow()
	if hwnd == 0 {
		return false
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err != nil {
		return false
	}
	if shell := s.lookup(pid, 0); shell != nil && shell.path == s.shellPath {
		s.desktopRoot = shell
	}
	return node == s.desktopRoot
}

// At logon the normal ancestry is Explorer <- userinit <- winlogon <- smss.
// Only skip an unavailable, exited launcher on this verified desktop branch.
// The caller still evaluates inherited rules on every identified ancestor.
func (s *routingSearcher) logonBoundary(shell *processNode) *processNode {
	node := shell
	for _, image := range []string{"userinit.exe", "winlogon.exe", "smss.exe"} {
		parent := node.parent
		if parent == nil || parent.path == "" {
			break
		}
		if s.systemDir == "" || parent.path != filepath.Join(s.systemDir, image) {
			return nil
		}
		node = parent
	}
	if !node.parentKnown || node.parentID <= 4 || (node.parent != nil && node.parent.path != "") {
		return nil
	}
	if node == shell && !shell.born.Before(s.trackingSince) {
		return nil // No recorded launcher for a shell born during tracking.
	}
	if !node.parentGone {
		node.parentGone = s.originalParentGone(node)
	}
	if node.parentGone {
		return node
	}
	return nil
}

func (s *routingSearcher) originalParentGone(node *processNode) bool {
	if p := node.parent; p != nil && !p.exited.IsZero() {
		return true
	}
	if current := s.nodes[node.parentID]; current != nil && current.born.After(node.born) {
		return true
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, node.parentID)
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer windows.CloseHandle(h)
	var created, ended, kernel, user windows.Filetime
	return windows.GetProcessTimes(h, &created, &ended, &kernel, &user) == nil &&
		(time.Unix(0, created.Nanoseconds()).After(node.born) || ended.HighDateTime != 0 || ended.LowDateTime != 0)
}

func (s *routingSearcher) ruleFor(path string) (applicationRule, bool) {
	if filepath.IsAbs(path) {
		if rule, ok := s.rules[path]; ok {
			return rule, true
		}
		if key := packageRuleKey(path); key != "" {
			rule, ok := s.rules[key]
			return rule, ok
		}
	}
	return applicationRule{}, false
}

func (s *routingSearcher) ResetCache() {}

func (s *routingSearcher) Close() error {
	s.closeOnce.Do(func() {
		if s.stopTrace != nil {
			_ = s.stopTrace()
		}
		if s.consumer != nil {
			_ = s.consumer.Stop()
		}
	})
	return nil
}

func (s *routingSearcher) lookup(pid uint32, depth int) *processNode {
	if pid <= 4 || depth >= 64 {
		return nil
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(handle)
	var created, ended, kernel, user windows.Filetime
	if windows.GetProcessTimes(handle, &created, &ended, &kernel, &user) != nil {
		return nil
	}
	born := time.Unix(0, created.Nanoseconds())
	old := s.nodes[pid]
	if old != nil && old.born.Equal(born) && old.path != "" && old.parentKnown && (old.parentID <= 4 || old.parent != nil) {
		return old
	}
	var image [32768]uint16
	size := uint32(len(image))
	var path string
	if windows.QueryFullProcessImageName(handle, 0, &image[0], &size) == nil {
		path = normalizePath(windows.UTF16ToString(image[:size]))
	}
	var basic windows.PROCESS_BASIC_INFORMATION
	var given uint32
	parentID := uint32(0)
	parentKnown := windows.NtQueryInformationProcess(handle, windows.ProcessBasicInformation, unsafe.Pointer(&basic), uint32(unsafe.Sizeof(basic)), &given) == nil
	if parentKnown {
		parentID = uint32(basic.InheritedFromUniqueProcessId)
	}
	node := old
	if node == nil || !node.born.Equal(born) {
		node = &processNode{born: born, parentID: parentID}
		s.nodes[pid] = node
	}
	if path != "" {
		node.path = path
	}
	if ended.HighDateTime != 0 || ended.LowDateTime != 0 {
		node.exited = time.Unix(0, ended.Nanoseconds())
	}
	if parentKnown {
		node.parentID = parentID
		node.parentKnown = true
	}
	if (s.inherit || node.path == s.self) && node.parent == nil && node.parentID > 4 && node.parentID != pid {
		live := s.lookup(node.parentID, depth+1)
		if live == nil {
			live = s.nodes[node.parentID]
			if live != nil && live.exited.IsZero() {
				// Without a live handle or an exit timestamp the cached PID
				// alone cannot establish that this parent existed at birth.
				live = nil
			}
		}
		if isParent(live, born) {
			node.parent = live
		}
	}
	return node
}

func isParent(node *processNode, childBorn time.Time) bool {
	return node != nil && node.born.Before(childBorn) && (node.exited.IsZero() || !node.exited.Before(childBorn))
}

func (s *routingSearcher) seed() {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		s.mu.Lock()
		s.lookup(entry.ProcessID, 0)
		s.mu.Unlock()
	}
}

func (s *routingSearcher) startTrace(name string) error {
	const wnodeTracedGUID = 0x00020000
	provider := etw.Provider{Name: "Microsoft-Windows-Kernel-Process",
		GUID: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", EnableLevel: 4, MatchAnyKeyword: 0x10,
		Filter: []uint16{1, 2}}
	newProperties := func() *etw.EventTraceProperties {
		p := etw.NewRealTimeEventTraceSessionProperties(name)
		p.Wnode.Flags = wnodeTracedGUID
		p.FlushTimer = 1
		return p
	}
	wide, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var handle syscall.Handle
	if err = etw.StartTrace(&handle, wide, newProperties()); errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		// The routing session mutex is already held, so only a stale instance
		// of ProxyRey's own trace can have this name.
		if stopErr := etw.ControlTrace(0, wide, newProperties(), etw.EVENT_TRACE_CONTROL_STOP); stopErr != nil {
			return fmt.Errorf("ControlTrace: %w", stopErr)
		}
		err = etw.StartTrace(&handle, wide, newProperties())
	}
	if err != nil {
		return fmt.Errorf("StartTrace: %w", err)
	}
	s.stopTrace = func() error {
		return etw.ControlTrace(handle, nil, newProperties(), etw.EVENT_TRACE_CONTROL_STOP)
	}
	// Enable the process keyword only. The consumer filters start and stop
	// locally, so the provider need not accept a session event-ID descriptor.
	id := etw.MustParseGUIDFromString(provider.GUID)
	if err := etw.EnableTraceEx2(handle, id, etw.EVENT_CONTROL_CODE_ENABLE_PROVIDER,
		provider.EnableLevel, provider.MatchAnyKeyword, 0, 0, nil); err != nil {
		return fmt.Errorf("EnableTraceEx2: %w", err)
	}
	s.consumer = etw.NewRealTimeConsumer(context.Background()).FromTraceNames(name)
	s.consumer.InitFilters([]etw.Provider{provider})
	s.consumer.PreparedCallback = func(event *etw.EventRecordHelper) error {
		event.SelectFields("ProcessID", "ParentProcessID", "ImageName")
		return nil
	}
	s.consumer.EventCallback = s.onProcessEvent
	if err := s.consumer.Start(); err != nil {
		return fmt.Errorf("OpenTrace: %w", err)
	}
	return nil
}

func (s *routingSearcher) onProcessEvent(event *etw.Event) error {
	pid := readEventPID(event, "ProcessID")
	if pid <= 4 {
		return nil
	}
	stamp := event.System.TimeCreated.SystemTime
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.nodes[pid]
	if old != nil && old.born.After(stamp) {
		return nil // delayed event for an earlier occupant of this PID
	}
	switch event.System.EventID {
	case 1:
		if node := s.lookup(pid, 0); node != nil && !node.born.After(stamp) {
			break
		}
		if current := s.nodes[pid]; current != nil && current.born.After(stamp) {
			break
		}
		path, _ := event.GetPropertyString("ImageName")
		parentID := readEventPID(event, "ParentProcessID")
		node := &processNode{born: stamp, path: s.toDosPath(path), parentID: parentID, parentKnown: parentID != 0}
		if parent := s.nodes[parentID]; isParent(parent, stamp) {
			node.parent = parent
		}
		s.nodes[pid] = node
	case 2:
		if old != nil && (old.exited.IsZero() || stamp.Before(old.exited)) {
			old.exited = stamp
		}
	}
	if stamp.After(s.nextPrune) {
		for id, node := range s.nodes {
			if !node.exited.IsZero() && stamp.Sub(node.exited) > time.Minute {
				delete(s.nodes, id)
			}
		}
		s.nextPrune = stamp.Add(time.Minute)
	}
	return nil
}

func readEventPID(event *etw.Event, name string) uint32 {
	s, _ := event.GetPropertyString(name)
	base := 10
	if strings.HasPrefix(s, "0x") {
		base, s = 16, s[2:]
	}
	pid, _ := strconv.ParseUint(s, base, 32)
	return uint32(pid)
}

func (s *routingSearcher) toDosPath(path string) string {
	if path == "" {
		return ""
	}
	path = strings.ToLower(path)
	for volume, drive := range s.volumes {
		if strings.HasPrefix(path, volume+`\`) {
			return normalizePath(drive + path[len(volume):])
		}
	}
	if strings.HasPrefix(path, `\systemroot\`) {
		path = os.Getenv("SystemRoot") + path[len(`\systemroot`):]
	}
	return normalizePath(strings.TrimPrefix(path, `\??\`))
}

func volumeNames() map[string]string {
	volumes := make(map[string]string)
	for letter := 'A'; letter <= 'Z'; letter++ {
		drive := string(letter) + ":"
		name, _ := windows.UTF16PtrFromString(drive)
		var target [4096]uint16
		if n, err := windows.QueryDosDevice(name, &target[0], uint32(len(target))); err == nil && n > 0 {
			volumes[strings.ToLower(windows.UTF16ToString(target[:n]))] = drive
		}
	}
	return volumes
}

func acquireSession() (func(), error) {
	name, _ := windows.UTF16PtrFromString(`Global\ProxyRey.ActiveSession`)
	handle, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		windows.CloseHandle(handle)
		return nil, errors.New("ProxyRey уже запущен. Отключите туннель в другом окне")
	}
	if err != nil {
		return nil, err
	}
	return func() { windows.CloseHandle(handle) }, nil
}
