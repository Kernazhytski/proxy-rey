package main

import (
	"net/netip"

	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing/common/winiphlpapi"
)

// UDP owner tables have no remote endpoint. Windows may list several
// processes for the same local port, including wildcard bindings.
type ownerMatch struct {
	pid       uint32
	ambiguous bool
}

func (m *ownerMatch) add(pid uint32) {
	if pid == 0 || (m.pid != 0 && m.pid != pid) {
		m.ambiguous = true
	}
	m.pid = pid
}

func (m *ownerMatch) result() (uint32, error) {
	if m.pid == 0 || m.ambiguous {
		return 0, process.ErrNotFound
	}
	return m.pid, nil
}

func socketOwner(network string, source, destination netip.AddrPort) (uint32, error) {
	var match ownerMatch
	port := winiphlpapi.DwordToPort
	addr := winiphlpapi.DwordToAddr
	source = netip.AddrPortFrom(source.Addr().Unmap().WithZone(""), source.Port())
	destination = netip.AddrPortFrom(destination.Addr().Unmap().WithZone(""), destination.Port())
	switch {
	case network == "tcp" && source.Addr().Is4():
		rows, err := winiphlpapi.GetExtendedTcpTable()
		if err != nil {
			return 0, err
		}
		for _, row := range rows {
			if port(row.DwLocalPort) == source.Port() && port(row.DwRemotePort) == destination.Port() &&
				addr(row.DwLocalAddr) == source.Addr() && addr(row.DwRemoteAddr) == destination.Addr() {
				match.add(row.DwOwningPid)
			}
		}
	case network == "tcp":
		rows, err := winiphlpapi.GetExtendedTcp6Table()
		if err != nil {
			return 0, err
		}
		for _, row := range rows {
			if port(row.DwLocalPort) == source.Port() && port(row.DwRemotePort) == destination.Port() &&
				netip.AddrFrom16(row.UcLocalAddr) == source.Addr() && netip.AddrFrom16(row.UcRemoteAddr) == destination.Addr() {
				match.add(row.DwOwningPid)
			}
		}
	case network == "udp" && source.Addr().Is4():
		rows, err := winiphlpapi.GetExtendedUdpTable()
		if err != nil {
			return 0, err
		}
		for _, row := range rows {
			if port(row.DwLocalPort) == source.Port() && (addr(row.DwLocalAddr) == source.Addr() || row.DwLocalAddr == 0) {
				match.add(row.DwOwningPid)
			}
		}
	case network == "udp":
		rows, err := winiphlpapi.GetExtendedUdp6Table()
		if err != nil {
			return 0, err
		}
		for _, row := range rows {
			local := netip.AddrFrom16(row.UcLocalAddr)
			if port(row.DwLocalPort) == source.Port() && (local == source.Addr() || local.IsUnspecified()) {
				match.add(row.DwOwningPid)
			}
		}
	}
	return match.result()
}
