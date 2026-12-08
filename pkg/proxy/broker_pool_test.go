package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cbeuw/connutil"
	"github.com/pion/stun/v3"
	"github.com/pion/turn/v5"
)

func TestBrokerPoolOneAllocPerIPAndFailover(t *testing.T) {
	lease := BrokerLease{
		LeaseID:    "lease-1",
		Provider:   "max",
		Username:   "1796245000:111222",
		Credential: "cred-1",
		Servers: []string{
			"155.212.193.10:19302",
			"155.212.197.11:19302",
			"155.212.199.12:19302",
			"155.212.205.13:19302",
		},
		BackupServers: []string{
			"155.212.207.14:19302",
			"155.212.209.15:19302",
		},
		Streams:                    4,
		OmitRequestedAddressFamily: true,
		SendRefreshZeroOnClose:     true,
		ExpiresAt:                  time.Now().Add(6 * time.Hour),
		RefreshAfter:               time.Now().Add(3 * time.Hour),
	}

	bp, err := newBrokerPool(lease)
	if err != nil {
		t.Fatalf("newBrokerPool: %v", err)
	}

	// Acquire 4 streams: each must receive a unique primary server IP.
	assigned := make(map[string]int)
	for i := 0; i < 4; i++ {
		addr, creds, _, _, err := bp.acquire(i)
		if err != nil {
			t.Fatalf("acquire(%d): %v", i, err)
		}
		if creds.Username != lease.Username || creds.Password != lease.Credential {
			t.Fatalf("unexpected creds on conn %d", i)
		}
		if prev, dup := assigned[addr]; dup {
			t.Fatalf("duplicate IP %s assigned to conn %d and %d", addr, prev, i)
		}
		assigned[addr] = i
	}

	// Release conn 0, mark its primary IP failed (486), and re-acquire:
	// conn 0 must fail over to a free BackupServer rather than reusing any in-use IP or the failed IP.
	failedAddr := lease.Servers[0]
	bp.release(0, failedAddr)
	bp.markFailed(failedAddr, "quota_486", false)

	nextAddr, _, _, _, err := bp.acquire(0)
	if err != nil {
		t.Fatalf("acquire after 486 failover: %v", err)
	}
	if nextAddr == failedAddr {
		t.Fatalf("expected failover away from failed primary %s", failedAddr)
	}
	if nextAddr != lease.BackupServers[0] && nextAddr != lease.BackupServers[1] {
		t.Fatalf("expected backup server, got %s", nextAddr)
	}

	// Hot lease update preserves active inUse relays and clears failed/auth flags.
	bp.markFailed(nextAddr, "401 Unauthorized", true)
	h := bp.Health()
	if !h.AuthFailed || !h.NeedsRotation {
		t.Fatalf("expected AuthFailed=true and NeedsRotation=true, got %+v", h)
	}

	updated := lease
	updated.LeaseID = "lease-2"
	updated.Username = "1796245000:999888"
	updated.Credential = "cred-2"
	if err := bp.UpdateLease(updated); err != nil {
		t.Fatalf("UpdateLease: %v", err)
	}
	h2 := bp.Health()
	if h2.LeaseID != "lease-2" || h2.AuthFailed || h2.NeedsRotation || h2.ActiveRelays != 4 {
		t.Fatalf("unexpected health after UpdateLease: %+v", h2)
	}
}

func TestBrokerProxyZeroVKCallsAndCapsNumConns(t *testing.T) {
	lease := BrokerLease{
		LeaseID:    "lease-cap",
		Provider:   "max",
		Username:   "1796245000:123",
		Credential: "secret",
		Servers: []string{
			"155.212.193.10:19302",
			"155.212.197.11:19302",
		},
		Streams: 4,
	}
	p := NewProxy(Config{
		PeerAddr:         "127.0.0.1:56000",
		UseWrapA:         true,
		WrapAPassword:    "test-pass",
		UseUDP:           true,
		AllowTCPFallback: true,
		NumConns:         10, // must be clamped to len(Servers)=2
		BrokerLease:      &lease,
	})
	defer p.Stop()

	if p.credPool != nil {
		t.Fatalf("expected credPool to be nil in broker mode (zero VK calls)")
	}
	if p.brokerPool == nil {
		t.Fatalf("expected brokerPool to be initialized")
	}
	if p.config.NumConns != 2 {
		t.Fatalf("expected NumConns clamped to 2, got %d", p.config.NumConns)
	}
	stats := p.GetStats()
	if stats.CaptchaImageURL != "" || stats.CredPoolSize != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func xorRelayedAttr(ip net.IP, port int) stun.RawAttribute {
	ip4 := ip.To4()
	const magicCookie uint32 = 0x2112A442
	val := make([]byte, 8)
	val[0] = 0
	val[1] = 1 // IPv4
	binary.BigEndian.PutUint16(val[2:4], uint16(port)^uint16(magicCookie>>16))
	cookieBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(cookieBytes, magicCookie)
	for i := 0; i < 4; i++ {
		val[4+i] = ip4[i] ^ cookieBytes[i]
	}
	return stun.RawAttribute{Type: stun.AttrXORRelayedAddress, Value: val}
}

func lifetimeAttr(seconds uint32) stun.RawAttribute {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, seconds)
	return stun.RawAttribute{Type: stun.AttrLifetime, Value: val}
}

// buildFakeTurnResponse crafts a minimal STUN/TURN response matching pion/turn v5 expectations.
func buildFakeTurnResponse(req *stun.Message, username, password string, relayIP net.IP, relayPort int) ([]byte, error) {
	const realm = "okcdn.ru"
	const nonce = "test-nonce-123"

	_, miErr := req.Get(stun.AttrMessageIntegrity)
	hasAuth := miErr == nil

	if req.Type.Method == stun.MethodAllocate {
		if !hasAuth {
			resp, err := stun.Build(
				stun.NewTransactionIDSetter(req.TransactionID),
				stun.NewType(stun.MethodAllocate, stun.ClassErrorResponse),
				&stun.ErrorCodeAttribute{Code: stun.CodeUnauthorized, Reason: []byte("Unauthorized")},
				stun.NewRealm(realm),
				stun.NewNonce(nonce),
			)
			if err != nil {
				return nil, err
			}
			return resp.Raw, nil
		}
		resp, err := stun.Build(
			stun.NewTransactionIDSetter(req.TransactionID),
			stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse),
			xorRelayedAttr(relayIP, relayPort),
			lifetimeAttr(600),
			stun.NewLongTermIntegrity(username, realm, password),
			stun.Fingerprint,
		)
		if err != nil {
			return nil, err
		}
		return resp.Raw, nil
	}

	if req.Type.Method == stun.MethodRefresh {
		if !hasAuth {
			resp, err := stun.Build(
				stun.NewTransactionIDSetter(req.TransactionID),
				stun.NewType(stun.MethodRefresh, stun.ClassErrorResponse),
				&stun.ErrorCodeAttribute{Code: stun.CodeUnauthorized, Reason: []byte("Unauthorized")},
				stun.NewRealm(realm),
				stun.NewNonce(nonce),
			)
			if err != nil {
				return nil, err
			}
			return resp.Raw, nil
		}
		ltSec := uint32(600)
		if rawLT, gerr := req.Get(stun.AttrLifetime); gerr == nil && len(rawLT) == 4 {
			ltSec = binary.BigEndian.Uint32(rawLT)
		}
		resp, err := stun.Build(
			stun.NewTransactionIDSetter(req.TransactionID),
			stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse),
			lifetimeAttr(ltSec),
			stun.NewLongTermIntegrity(username, realm, password),
			stun.Fingerprint,
		)
		if err != nil {
			return nil, err
		}
		return resp.Raw, nil
	}

	if req.Type.Method == stun.MethodCreatePermission {
		resp, err := stun.Build(
			stun.NewTransactionIDSetter(req.TransactionID),
			stun.NewType(stun.MethodCreatePermission, stun.ClassSuccessResponse),
			stun.NewLongTermIntegrity(username, realm, password),
			stun.Fingerprint,
		)
		if err != nil {
			return nil, err
		}
		return resp.Raw, nil
	}

	if req.Type.Method == stun.MethodBinding {
		resp, err := stun.Build(
			stun.NewTransactionIDSetter(req.TransactionID),
			stun.BindingSuccess,
			&stun.XORMappedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 54321},
			stun.Fingerprint,
		)
		if err != nil {
			return nil, err
		}
		return resp.Raw, nil
	}
	return nil, nil
}

func TestBrokerNoAttr0017AndConfirmedRefreshZero(t *testing.T) {
	udpSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpSrv.Close()
	turnAddr := udpSrv.LocalAddr().String()

	const user = "1796245000:555000"
	const pass = "broker-cred-test"

	var mu sync.Mutex
	sawAttr0017 := false
	sawRefreshZero := false
	allocCount := 0

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rerr := udpSrv.ReadFrom(buf)
			if rerr != nil {
				return
			}
			msg := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if err := msg.Decode(); err != nil {
				continue
			}
			mu.Lock()
			if msg.Type.Method == stun.MethodAllocate {
				allocCount++
				for _, attr := range msg.Attributes {
					if attr.Type == stun.AttrType(0x0017) {
						sawAttr0017 = true
					}
				}
			}
			if msg.Type.Method == stun.MethodRefresh {
				if rawLT, gerr := msg.Get(stun.AttrLifetime); gerr == nil && len(rawLT) == 4 && binary.BigEndian.Uint32(rawLT) == 0 {
					sawRefreshZero = true
				}
			}
			mu.Unlock()

			reply, berr := buildFakeTurnResponse(msg, user, pass, net.IPv4(127, 0, 0, 1), 40000)
			if berr == nil && len(reply) > 0 {
				_, _ = udpSrv.WriteTo(reply, from)
			}
		}
	}()

	lease := BrokerLease{
		LeaseID:                    "lease-udp-wire",
		Provider:                   "max",
		Username:                   user,
		Credential:                 pass,
		Servers:                    []string{turnAddr},
		Streams:                    1,
		OmitRequestedAddressFamily: true,
		SendRefreshZeroOnClose:     true,
	}
	p := NewProxy(Config{
		PeerAddr:         "127.0.0.1:56000",
		UseUDP:           true,
		AllowTCPFallback: true,
		NumConns:         1,
		BrokerLease:      &lease,
	})
	defer p.Stop()
	p.peer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	conn1, conn2 := connutil.AsyncPacketPipe()
	defer conn1.Close()
	defer conn2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	var gave gaveBack
	creds := &TURNCreds{Username: user, Password: pass, Address: turnAddr, Addresses: []string{turnAddr}}

	done := make(chan error, 1)
	go func() {
		done <- p.runTURN(ctx, turnAddr, creds, conn2, 0, 0, 1, &gave, ready)
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("runTURN failed before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for UDP TURN allocation")
	}

	// Cancel session and verify confirmed Refresh(0) was sent on teardown.
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for runTURN teardown")
	}

	mu.Lock()
	defer mu.Unlock()
	if allocCount == 0 {
		t.Fatalf("expected at least 1 STUN Allocate packet")
	}
	if sawAttr0017 {
		t.Fatalf("pion/turn sent 0x0017 REQUESTED-ADDRESS-FAMILY for IPv4; okcdn rejects it with 440")
	}
	if !sawRefreshZero {
		t.Fatalf("expected confirmed Refresh(LIFETIME=0) on UDP teardown")
	}
	if p.BrokerHealth().UsingTCPFallback {
		t.Fatalf("expected UDP to succeed without TCP fallback")
	}
}

func TestBrokerUDPFallbackToTCPAndResetOnNetworkChanged(t *testing.T) {
	prevTimeout := udpAllocateTimeout
	udpAllocateTimeout = 150 * time.Millisecond
	defer func() { udpAllocateTimeout = prevTimeout }()

	// Listen on TCP for TURN, while binding the SAME port on UDP and silently
	// blackholing all UDP packets to simulate a UDP-blocked network.
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	turnAddr := tcpLn.Addr().String()

	udpBlackhole, err := net.ListenPacket("udp4", turnAddr)
	if err != nil {
		t.Fatalf("listen udp blackhole on %s: %v", turnAddr, err)
	}
	defer udpBlackhole.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, rerr := udpBlackhole.ReadFrom(buf); rerr != nil {
				return
			}
		}
	}()

	const user = "1796245000:777000"
	const pass = "broker-tcp-fallback"

	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				var pending []byte
				for {
					n, rerr := conn.Read(buf)
					if rerr != nil {
						return
					}
					pending = append(pending, buf[:n]...)
					for len(pending) >= 20 {
						msgLen := int(binary.BigEndian.Uint16(pending[2:4]))
						total := 20 + msgLen
						if len(pending) < total {
							break
						}
						pkt := append([]byte(nil), pending[:total]...)
						pending = pending[total:]
						msg := &stun.Message{Raw: pkt}
						if derr := msg.Decode(); derr != nil {
							continue
						}
						reply, berr := buildFakeTurnResponse(msg, user, pass, net.IPv4(127, 0, 0, 1), 41000)
						if berr == nil && len(reply) > 0 {
							_, _ = conn.Write(reply)
						}
					}
				}
			}(c)
		}
	}()

	lease := BrokerLease{
		LeaseID:    "lease-tcp-fb",
		Provider:   "max",
		Username:   user,
		Credential: pass,
		Servers:    []string{turnAddr},
		Streams:    1,
	}
	p := NewProxy(Config{
		PeerAddr:         "127.0.0.1:56000",
		UseUDP:           true,
		AllowTCPFallback: true,
		NumConns:         1,
		BrokerLease:      &lease,
	})
	defer p.Stop()
	p.peer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	conn1, conn2 := connutil.AsyncPacketPipe()
	defer conn1.Close()
	defer conn2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	var gave gaveBack
	creds := &TURNCreds{Username: user, Password: pass, Address: turnAddr, Addresses: []string{turnAddr}}

	done := make(chan error, 1)
	go func() {
		done <- p.runTURN(ctx, turnAddr, creds, conn2, 0, 0, 1, &gave, ready)
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("runTURN failed instead of falling back to TCP: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for TCP fallback TURN allocation")
	}

	if !p.BrokerHealth().UsingTCPFallback {
		t.Fatalf("expected UsingTCPFallback=true after UDP timeout + TCP success")
	}

	cancel()
	<-done

	// NetworkChanged() must clear the cached UDP-blocked flag so UDP is retried on the new network.
	p.NetworkChanged()
	if p.BrokerHealth().UsingTCPFallback {
		t.Fatalf("expected UsingTCPFallback=false after NetworkChanged()")
	}
}

func TestBrokerUDPBlockedExpiresAfterTTLandTCPAllocateBounded(t *testing.T) {
	lease := BrokerLease{
		LeaseID:    "lease-ttl",
		Provider:   "max",
		Username:   "1796245000:111",
		Credential: "secret",
		Servers:    []string{"155.212.193.10:19302"},
		Streams:    1,
	}
	bp, err := newBrokerPool(lease)
	if err != nil {
		t.Fatalf("newBrokerPool: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	bp.now = func() time.Time { return now }

	bp.MarkUDPBlocked()
	if !bp.UseTCPFallback() || !bp.Health().UsingTCPFallback {
		t.Fatalf("expected TCP fallback immediately after MarkUDPBlocked")
	}

	// Still active before TTL expires.
	now = now.Add(brokerUDPBlockedTTL - time.Second)
	if !bp.UseTCPFallback() {
		t.Fatalf("expected TCP fallback before TTL expires")
	}

	// Automatically expires after TTL so transient mobile spikes recover to UDP.
	now = now.Add(2 * time.Second)
	if bp.UseTCPFallback() || bp.Health().UsingTCPFallback {
		t.Fatalf("expected TCP fallback to expire after brokerUDPBlockedTTL")
	}

	// ClearUDPBlocked immediately restores UDP (used on TCP RST).
	bp.MarkUDPBlocked()
	if !bp.UseTCPFallback() {
		t.Fatalf("expected TCP fallback after re-marking")
	}
	bp.ClearUDPBlocked()
	if bp.UseTCPFallback() {
		t.Fatalf("expected ClearUDPBlocked to re-enable UDP immediately")
	}

	// Stalled TCP TURN server must fail within tcpAllocateTimeout rather than hanging.
	prevTCPTimeout := tcpAllocateTimeout
	tcpAllocateTimeout = 200 * time.Millisecond
	t.Cleanup(func() { tcpAllocateTimeout = prevTCPTimeout })

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		c, aerr := tcpLn.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		// Accept TCP connection but never reply to STUN Allocate.
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
		time.Sleep(2 * time.Second)
	}()

	turnAddr := tcpLn.Addr().String()
	lease.Servers = []string{turnAddr}
	p := NewProxy(Config{
		PeerAddr:         "127.0.0.1:56000",
		UseUDP:           false,
		AllowTCPFallback: true,
		NumConns:         1,
		BrokerLease:      &lease,
	})
	defer p.Stop()
	p.peer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	conn1, conn2 := connutil.AsyncPacketPipe()
	defer conn1.Close()
	defer conn2.Close()

	var gave gaveBack
	creds := &TURNCreds{Username: lease.Username, Password: lease.Credential, Address: turnAddr, Addresses: []string{turnAddr}}
	start := time.Now()
	rerr := p.runTURN(context.Background(), turnAddr, creds, conn2, 0, 0, 1, &gave, nil)
	if rerr == nil {
		t.Fatalf("expected timeout error from stalled TCP TURN relay")
	}
	if !strings.Contains(rerr.Error(), "timeout") {
		t.Fatalf("expected timeout error from stalled TCP TURN relay, got: %v", rerr)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stalled TCP allocate took %s, expected bounded by tcpAllocateTimeout", elapsed)
	}
}

func TestBrokerTCPDefaultAndUDPFallbackWithTTLAndReset(t *testing.T) {
	prevTCPTimeout := tcpAllocateTimeout
	tcpAllocateTimeout = 150 * time.Millisecond
	t.Cleanup(func() { tcpAllocateTimeout = prevTCPTimeout })

	// Bind a UDP fake TURN server and a TCP listener on the SAME port that
	// accepts connections and blackholes STUN Allocate to trigger TCP->UDP fallback.
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	turnAddr := tcpLn.Addr().String()

	udpSrv, err := net.ListenPacket("udp4", turnAddr)
	if err != nil {
		t.Fatalf("listen udp on %s: %v", turnAddr, err)
	}
	defer udpSrv.Close()

	const user = "1796245000:888000"
	const pass = "broker-udp-fallback"

	// TCP blackhole: accept and stall.
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				time.Sleep(2 * time.Second)
			}(c)
		}
	}()

	// UDP server: answer STUN/TURN cleanly.
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rerr := udpSrv.ReadFrom(buf)
			if rerr != nil {
				return
			}
			msg := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if derr := msg.Decode(); derr != nil {
				continue
			}
			reply, berr := buildFakeTurnResponse(msg, user, pass, net.IPv4(127, 0, 0, 1), 42000)
			if berr == nil && len(reply) > 0 {
				_, _ = udpSrv.WriteTo(reply, from)
			}
		}
	}()

	lease := BrokerLease{
		LeaseID:                "lease-tcp-default-udp-fb",
		Provider:               "max",
		Username:               user,
		Credential:             pass,
		Servers:                []string{turnAddr},
		Streams:                1,
		SendRefreshZeroOnClose: true,
	}
	p := NewProxy(Config{
		PeerAddr:         "127.0.0.1:56000",
		UseUDP:           false,
		AllowUDPFallback: true,
		NumConns:         1,
		BrokerLease:      &lease,
	})
	defer p.Stop()
	p.peer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	conn1, conn2 := connutil.AsyncPacketPipe()
	defer conn1.Close()
	defer conn2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	var gave gaveBack
	creds := &TURNCreds{Username: user, Password: pass, Address: turnAddr, Addresses: []string{turnAddr}}

	done := make(chan error, 1)
	go func() {
		done <- p.runTURN(ctx, turnAddr, creds, conn2, 0, 0, 1, &gave, ready)
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("runTURN failed instead of falling back to UDP: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for UDP fallback TURN allocation")
	}

	if !p.BrokerHealth().UsingUDPFallback {
		t.Fatalf("expected UsingUDPFallback=true after TCP timeout + UDP success")
	}

	cancel()
	<-done

	// Verify TTL expiry and NetworkChanged() reset.
	now := time.Unix(1_700_000_000, 0)
	p.brokerPool.now = func() time.Time { return now }
	p.brokerPool.MarkTCPBlocked()
	if !p.brokerPool.UseUDPFallback() {
		t.Fatalf("expected UseUDPFallback=true after MarkTCPBlocked")
	}
	now = now.Add(brokerTCPBlockedTTL + time.Second)
	if p.brokerPool.UseUDPFallback() {
		t.Fatalf("expected UseUDPFallback=false after brokerTCPBlockedTTL")
	}

	p.brokerPool.MarkTCPBlocked()
	p.NetworkChanged()
	if p.BrokerHealth().UsingUDPFallback {
		t.Fatalf("expected UsingUDPFallback=false after NetworkChanged()")
	}
}

func TestBrokerSendRefreshZeroOnCloseQuirkFalseSkipsDealloc(t *testing.T) {
	udpSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpSrv.Close()
	turnAddr := udpSrv.LocalAddr().String()

	const user = "1796245000:555001"
	const pass = "broker-no-refresh0"

	var mu sync.Mutex
	sawRefreshZero := false

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rerr := udpSrv.ReadFrom(buf)
			if rerr != nil {
				return
			}
			msg := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if derr := msg.Decode(); derr != nil {
				continue
			}
			if msg.Type.Method == stun.MethodRefresh {
				if rawLT, gerr := msg.Get(stun.AttrLifetime); gerr == nil && len(rawLT) == 4 && binary.BigEndian.Uint32(rawLT) == 0 {
					mu.Lock()
					sawRefreshZero = true
					mu.Unlock()
				}
			}
			reply, berr := buildFakeTurnResponse(msg, user, pass, net.IPv4(127, 0, 0, 1), 43000)
			if berr == nil && len(reply) > 0 {
				_, _ = udpSrv.WriteTo(reply, from)
			}
		}
	}()

	lease := BrokerLease{
		LeaseID:                "lease-no-refresh0",
		Provider:               "max",
		Username:               user,
		Credential:             pass,
		Servers:                []string{turnAddr},
		Streams:                1,
		SendRefreshZeroOnClose: false,
	}
	p := NewProxy(Config{
		PeerAddr:    "127.0.0.1:56000",
		UseUDP:      true,
		NumConns:    1,
		BrokerLease: &lease,
	})
	defer p.Stop()
	p.peer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	conn1, conn2 := connutil.AsyncPacketPipe()
	defer conn1.Close()
	defer conn2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	var gave gaveBack
	creds := &TURNCreds{Username: user, Password: pass, Address: turnAddr, Addresses: []string{turnAddr}}

	done := make(chan error, 1)
	go func() {
		done <- p.runTURN(ctx, turnAddr, creds, conn2, 0, 0, 1, &gave, ready)
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("runTURN failed: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for ready")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for teardown")
	}

	mu.Lock()
	defer mu.Unlock()
	if sawRefreshZero {
		t.Fatalf("expected no confirmed Refresh(0) when SendRefreshZeroOnClose=false")
	}
}

func TestBrokerPoolSeatCooldownPrefersAlternateRelay(t *testing.T) {
	lease := BrokerLease{
		LeaseID:       "lease-cool",
		Provider:      "max",
		Username:      "u",
		Credential:    "c",
		Servers:       []string{"155.212.193.10:19302"},
		BackupServers: []string{"155.212.207.14:19302"},
		Streams:       1,
	}
	bp, err := newBrokerPool(lease)
	if err != nil {
		t.Fatalf("newBrokerPool: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	bp.now = func() time.Time { return now }

	addr1, _, _, _, err := bp.acquire(0)
	if err != nil || addr1 != lease.Servers[0] {
		t.Fatalf("expected primary server, got %s err=%v", addr1, err)
	}

	var gave gaveBack
	gave.note(now)
	bp.releaseWithGave(0, addr1, &gave)

	// Immediately after release, primary is cooling down, so backup should be chosen.
	addr2, _, _, _, err := bp.acquire(0)
	if err != nil || addr2 != lease.BackupServers[0] {
		t.Fatalf("expected backup server while primary cools down, got %s err=%v", addr2, err)
	}

	// After cooldown expires, primary is eligible again.
	bp.releaseWithGave(0, addr2, nil)
	now = now.Add(brokerRelayCooldown + 100*time.Millisecond)
	addr3, _, _, _, err := bp.acquire(0)
	if err != nil || addr3 != lease.Servers[0] {
		t.Fatalf("expected primary after cooldown expiry, got %s err=%v", addr3, err)
	}
}

func TestBrokerSTUNBindingWakeProbeRestartsDeadLeg(t *testing.T) {
	origInit := stunBindingInitialProbeDelay
	origInterval := stunBindingKeepaliveInterval
	origProbeTimeout := stunBindingProbeTimeout
	origThrottle := stunBindingWakeThrottle
	origRetry := stunBindingWakeRetryDelay
	origJitter := stunBindingWakeJitterMax
	stunBindingInitialProbeDelay = 30 * time.Millisecond
	stunBindingKeepaliveInterval = 10 * time.Second
	stunBindingProbeTimeout = 150 * time.Millisecond
	stunBindingWakeThrottle = 0
	stunBindingWakeRetryDelay = 30 * time.Millisecond
	stunBindingWakeJitterMax = 0
	t.Cleanup(func() {
		stunBindingInitialProbeDelay = origInit
		stunBindingKeepaliveInterval = origInterval
		stunBindingProbeTimeout = origProbeTimeout
		stunBindingWakeThrottle = origThrottle
		stunBindingWakeRetryDelay = origRetry
		stunBindingWakeJitterMax = origJitter
	})

	udpSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpSrv.Close()
	turnAddr := udpSrv.LocalAddr().String()

	const user = "1796245000:555002"
	const pass = "broker-stun-wake"

	var mu sync.Mutex
	dropBindings := false
	bindingCount := 0
	bindingAnswered := make(chan struct{}, 4)

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rerr := udpSrv.ReadFrom(buf)
			if rerr != nil {
				return
			}
			msg := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if derr := msg.Decode(); derr != nil {
				continue
			}
			if msg.Type.Method == stun.MethodBinding {
				mu.Lock()
				drop := dropBindings
				if !drop {
					bindingCount++
				}
				mu.Unlock()
				if drop {
					continue
				}
				select {
				case bindingAnswered <- struct{}{}:
				default:
				}
			}
			reply, berr := buildFakeTurnResponse(msg, user, pass, net.IPv4(127, 0, 0, 1), 44000)
			if berr == nil && len(reply) > 0 {
				_, _ = udpSrv.WriteTo(reply, from)
			}
		}
	}()

	lease := BrokerLease{
		LeaseID:    "lease-stun-wake",
		Provider:   "max",
		Username:   user,
		Credential: pass,
		Servers:    []string{turnAddr},
		Streams:    1,
	}
	p := NewProxy(Config{
		PeerAddr:      "127.0.0.1:56000",
		UseUDP:        true,
		UseWrapA:      true,
		WrapAPassword: "test-pass",
		NumConns:      1,
		BrokerLease:   &lease,
	})
	defer p.Stop()
	p.peer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	conn1, conn2 := connutil.AsyncPacketPipe()
	defer conn1.Close()
	defer conn2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	var gave gaveBack
	creds := &TURNCreds{Username: user, Password: pass, Address: turnAddr, Addresses: []string{turnAddr}}

	done := make(chan error, 1)
	go func() {
		done <- p.runTURN(ctx, turnAddr, creds, conn2, 0, 0, 1, &gave, ready)
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("runTURN failed early: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for ready")
	}

	// Wait for the initial STUN Binding probe (after 30ms) to confirm relay support.
	select {
	case <-bindingAnswered:
	case <-time.After(2 * time.Second):
		t.Fatalf("initial STUN Binding probe was not sent")
	}
	// Give the keepalive goroutine time to finish its 30ms initial probe too.
	time.Sleep(80 * time.Millisecond)

	// Blackhole further STUN Binding responses and trigger a wake broadcast.
	mu.Lock()
	dropBindings = true
	mu.Unlock()
	p.broadcastWake()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean leg exit on wake STUN failure, got error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("dead TURN leg did not exit after wake STUN Binding failure")
	}
}

func TestBrokerPoolWakeChannelDoesNotFireOnFailureOrCooldown(t *testing.T) {
	now := time.Date(2026, 12, 8, 9, 21, 20, 0, time.UTC)
	lease := BrokerLease{
		LeaseID:    "lease-wake-guard",
		Provider:   "max",
		Username:   "user-1",
		Credential: "cred-1",
		Servers: []string{
			"155.212.193.12:19302",
			"155.212.197.1:19302",
		},
		Streams: 2,
	}
	bp, err := newBrokerPool(lease)
	if err != nil {
		t.Fatalf("newBrokerPool: %v", err)
	}
	bp.now = func() time.Time { return now }

	closed := func(ch <-chan struct{}) bool {
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}

	addr0, _, _, _, err := bp.acquire(0)
	if err != nil {
		t.Fatalf("acquire(0): %v", err)
	}
	addr1, _, _, _, err := bp.acquire(1)
	if err != nil {
		t.Fatalf("acquire(1): %v", err)
	}

	// 1. Failing a relay (486) and releasing it must NOT wake dormant workers.
	ch := bp.wakeChannel()
	bp.markFailed(addr0, "quota_486", false)
	if closed(ch) {
		t.Fatalf("markFailed closed wakeChannel and would wake dormant workers into a 486 storm")
	}
	bp.releaseWithGave(0, addr0, nil)
	if closed(ch) {
		t.Fatalf("releaseWithGave closed wakeChannel for a relay in 486 cooldown")
	}

	// 2. Releasing a relay that enters short seatcool must NOT wake dormant workers.
	var gave gaveBack
	gave.note(now)
	bp.releaseWithGave(1, addr1, &gave)
	if closed(ch) {
		t.Fatalf("releaseWithGave closed wakeChannel for a relay still in seatcool")
	}

	// 3. Releasing a healthy, non-cooling relay DOES wake waiters.
	now = now.Add(brokerRelayCooldown + time.Second)
	addrReady, _, _, _, err := bp.acquire(1)
	if err != nil {
		t.Fatalf("re-acquire(1): %v", err)
	}
	ch = bp.wakeChannel()
	bp.release(1, addrReady)
	if !closed(ch) {
		t.Fatalf("release of a ready healthy relay did not close wakeChannel")
	}

	// 4. Hot lease rotation DOES wake dormant workers immediately.
	ch = bp.wakeChannel()
	rotated := lease
	rotated.LeaseID = "lease-wake-guard-2"
	rotated.Username = "user-2"
	rotated.Credential = "cred-2"
	if err := bp.UpdateLease(rotated); err != nil {
		t.Fatalf("UpdateLease: %v", err)
	}
	if !closed(ch) {
		t.Fatalf("UpdateLease did not close wakeChannel")
	}

	// 5. Network reset DOES wake dormant workers immediately.
	ch = bp.wakeChannel()
	bp.ResetNetworkState()
	if !closed(ch) {
		t.Fatalf("ResetNetworkState did not close wakeChannel")
	}
}

func TestBrokerPoolRecordTCPDegradationAndStreamCap(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 34, 0, 0, time.UTC)
	servers := make([]string, 10)
	for i := range servers {
		servers[i] = fmt.Sprintf("198.51.100.%d:19302", i+1)
	}
	lease := BrokerLease{
		LeaseID:    "lease-tcp-degrade",
		Provider:   "max",
		Username:   "user-1",
		Credential: "cred-1",
		Servers:    servers,
		Streams:    10,
	}
	bp, err := newBrokerPool(lease)
	if err != nil {
		t.Fatalf("newBrokerPool: %v", err)
	}
	if bp.lease.Streams != 10 {
		t.Fatalf("expected 10 streams to be accepted, got %d", bp.lease.Streams)
	}
	bp.now = func() time.Time { return now }

	// Single reset does not switch yet.
	switched, count := bp.RecordTCPDegradation("reader_reset")
	if switched || count != 1 || bp.UseUDPFallback() {
		t.Fatalf("expected 1st reset to stay on TCP, got switched=%v count=%d fallback=%v", switched, count, bp.UseUDPFallback())
	}

	// After window expires, the old reset is pruned so next one is count=1 again.
	now = now.Add(brokerTCPDegradeWindow + time.Second)
	switched, count = bp.RecordTCPDegradation("reader_reset")
	if switched || count != 1 || bp.UseUDPFallback() {
		t.Fatalf("expected stale reset to prune, got switched=%v count=%d fallback=%v", switched, count, bp.UseUDPFallback())
	}

	// Second reset inside window flips to UDP fallback.
	now = now.Add(5 * time.Second)
	allocStartedBefore := now.Add(-1 * time.Second)
	switched, count = bp.RecordTCPDegradation("wrap_a_dtls_failed")
	if !switched || count != 2 || !bp.UseUDPFallback() {
		t.Fatalf("expected 2nd reset to switch to UDP fallback, got switched=%v count=%d fallback=%v", switched, count, bp.UseUDPFallback())
	}

	// An older in-flight TCP allocate completing must not wipe the fresher fallback.
	bp.ClearTCPBlockedIfBefore(allocStartedBefore)
	if !bp.UseUDPFallback() {
		t.Fatalf("ClearTCPBlockedIfBefore wiped a newer MarkTCPBlocked")
	}

	// ResetNetworkState clears both fallback and failure window.
	bp.ResetNetworkState()
	if bp.UseUDPFallback() {
		t.Fatalf("ResetNetworkState did not clear UDP fallback")
	}
	switched, count = bp.RecordTCPDegradation("reader_reset")
	if switched || count != 1 {
		t.Fatalf("expected cleared failure window after ResetNetworkState, got switched=%v count=%d", switched, count)
	}
}

func TestBrokerUDPFallbackRecoversToTCPWhenUDPBlocked(t *testing.T) {
	prevUDPTimeout := udpAllocateTimeout
	udpAllocateTimeout = 150 * time.Millisecond
	t.Cleanup(func() { udpAllocateTimeout = prevUDPTimeout })

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	turnAddr := tcpLn.Addr().String()

	// UDP blackhole on the same port.
	udpSrv, err := net.ListenPacket("udp4", turnAddr)
	if err != nil {
		t.Fatalf("listen udp on %s: %v", turnAddr, err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, rerr := udpSrv.ReadFrom(buf); rerr != nil {
				return
			}
		}
	}()

	const user = "1796245000:888999"
	const pass = "broker-tcp-recovery"

	// TCP server answers STUN/TURN cleanly via STUNConn framing.
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc := turn.NewSTUNConn(conn)
				buf := make([]byte, 2048)
				for {
					n, _, rerr := sc.ReadFrom(buf)
					if rerr != nil {
						return
					}
					msg := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
					if derr := msg.Decode(); derr != nil {
						continue
					}
					reply, berr := buildFakeTurnResponse(msg, user, pass, net.IPv4(127, 0, 0, 1), 43000)
					if berr == nil && len(reply) > 0 {
						_, _ = sc.WriteTo(reply, nil)
					}
				}
			}(c)
		}
	}()

	lease := BrokerLease{
		LeaseID:                "lease-udp-fb-recover-tcp",
		Provider:               "max",
		Username:               user,
		Credential:             pass,
		Servers:                []string{turnAddr},
		Streams:                1,
		SendRefreshZeroOnClose: true,
	}
	p := NewProxy(Config{
		PeerAddr:         "127.0.0.1:56000",
		UseUDP:           false,
		AllowUDPFallback: true,
		NumConns:         1,
		BrokerLease:      &lease,
	})
	defer p.Stop()
	p.peer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	// Simulate prior TCP degradation pushing the pool into UDP fallback mode.
	p.brokerPool.MarkTCPBlocked()

	conn1, conn2 := connutil.AsyncPacketPipe()
	defer conn1.Close()
	defer conn2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	var gave gaveBack
	creds := &TURNCreds{Username: user, Password: pass, Address: turnAddr, Addresses: []string{turnAddr}}

	done := make(chan error, 1)
	go func() {
		done <- p.runTURN(ctx, turnAddr, creds, conn2, 0, 0, 1, &gave, ready)
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("runTURN failed instead of recovering to TCP when UDP was blocked: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for TCP recovery after UDP fallback failure")
	}

	if p.BrokerHealth().UsingUDPFallback {
		t.Fatalf("expected UsingUDPFallback=false after UDP failed and TCP recovered")
	}
	cancel()
	<-done
}

func TestBrokerTCPReaderResetHookTriggersUDPFallback(t *testing.T) {
	lease := BrokerLease{
		LeaseID:    "lease-tcp-rst-hook",
		Provider:   "max",
		Username:   "user-rst",
		Credential: "cred-rst",
		Servers:    []string{"198.51.100.1:19302", "198.51.100.2:19302"},
		Streams:    2,
	}
	p := NewProxy(Config{
		PeerAddr:         "127.0.0.1:56000",
		UseUDP:           false,
		AllowUDPFallback: true,
		NumConns:         2,
		BrokerLease:      &lease,
	})
	defer p.Stop()

	var leg0, leg1 relayLeg
	leg0.gave.watch(func() {}, 0, false)
	leg1.gave.watch(func() {}, 1, false)
	p.attachBrokerReaderEndedHook(&leg0, 0)
	p.attachBrokerReaderEndedHook(&leg1, 1)

	rstMsg := "Failed to read: read tcp4 26.170.148.115:33758->155.212.193.44:19302: read: connection reset by peer. Exiting loop"
	leg0.gave.life.onReaderEnded(rstMsg)
	if p.BrokerHealth().UsingUDPFallback {
		t.Fatalf("expected 1st TCP reset not to switch to UDP fallback yet")
	}
	leg1.gave.life.onReaderEnded(rstMsg)
	if !p.BrokerHealth().UsingUDPFallback {
		t.Fatalf("expected 2nd TCP reset within window to switch to UDP fallback")
	}
}
