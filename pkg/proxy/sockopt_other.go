//go:build !linux && !android

package proxy

func disablePathMTUDiscovery(int) {}
