package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func dnsClientOwns(pid uint32) bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString("Dnscache")
	service, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(service)
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	err = windows.QueryServiceStatusEx(service, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed)
	return err == nil && status.CurrentState == windows.SERVICE_RUNNING && status.ProcessId == pid
}

func windowsIPv6Disabled() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	flags, _, err := key.GetIntegerValue("DisabledComponents")
	const disableTunnelAndNativeIPv6 = 0x11
	if err != nil || flags&disableTunnelAndNativeIPv6 != disableTunnelAndNativeIPv6 {
		return false
	}

	// A registry change can be pending a reboot. Only omit IPv6 after the
	// operating system also reports no IPv6 on active non-loopback interfaces.
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return false
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err == nil && ip.To4() == nil && !ip.IsLoopback() {
				return false
			}
		}
	}
	return true
}

func ipv6Disabled() bool { return windowsIPv6Disabled() }

func waitForTunnelRoutes(ctx context.Context, ipv6 bool) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	var stableSince time.Time
	for {
		if tunnelRoutesActive(ipv6) {
			if stableSince.IsZero() {
				stableSince = time.Now()
			} else if time.Since(stableSince) >= time.Second {
				return nil
			}
		} else {
			stableSince = time.Time{}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Windows ещё не направляет новые соединения в туннель ProxyRey: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func tunnelRoutesActive(ipv6 bool) bool {
	if !usesTunnelSource("udp4", "1.1.1.1:443", tunnelIPv4) ||
		!usesTunnelSource("udp4", "208.67.222.222:443", tunnelIPv4) {
		return false
	}
	return !ipv6 || usesTunnelSource("udp6", "[2606:4700:4700::1111]:443", tunnelIPv6)
}

// Connecting a UDP socket selects its source address. No datagram is sent.
func usesTunnelSource(network, destination, source string) bool {
	remote := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(destination))
	conn, err := net.DialUDP(network, nil, remote)
	if err != nil {
		return false
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr() == netip.MustParseAddr(source)
}
