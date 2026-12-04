package main

import (
	"net"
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
