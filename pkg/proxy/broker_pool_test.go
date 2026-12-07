package proxy

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cbeuw/connutil"
	"github.com/pion/stun/v3"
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
