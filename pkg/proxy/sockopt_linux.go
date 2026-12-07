//go:build linux || android

package proxy

import "syscall"

// disablePathMTUDiscovery clears the IPv4 DF bit on connected TURN UDP sockets
// so lower-MTU paths (such as Android Wi-Fi hotspots over LTE) fragment instead
// of returning ICMP Fragmentation Needed (EMSGSIZE), which otherwise exits
// pion/turn's read loop permanently.
func disablePathMTUDiscovery(fd int) {
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_DONT)
}
