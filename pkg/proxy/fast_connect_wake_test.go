package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cbeuw/connutil"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
)

// TestDialDTLSWrapARetryReusesPipeAfterAttempt1Timeout verifies the fix for the
// closed-pipe retry bug: when DTLS handshake attempt 1 times out, attempt 2 must
// still be able to complete a full DTLS handshake over the same AsyncPacketPipe
// + wrapAPacketConn without hitting "io: read/write on closed pipe".
func TestDialDTLSWrapARetryReusesPipeAfterAttempt1Timeout(t *testing.T) {
	origTimeouts := wrapADTLSAttemptTimeouts
	wrapADTLSAttemptTimeouts = [2]time.Duration{150 * time.Millisecond, 3 * time.Second}
	t.Cleanup(func() { wrapADTLSAttemptTimeouts = origTimeouts })

	key, err := deriveWrapAKey("retry-test-pass")
	if err != nil {
		t.Fatalf("deriveWrapAKey: %v", err)
	}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	cliPipe, srvPipe := connutil.AsyncPacketPipe()
	defer cliPipe.Close()
	defer srvPipe.Close()

	cliWrap, err := newWrapAPacketConn(cliPipe, peer, key)
	if err != nil {
		t.Fatalf("newWrapAPacketConn(cli): %v", err)
	}
	srvWrap, err := newWrapAPacketConn(srvPipe, peer, key)
	if err != nil {
		t.Fatalf("newWrapAPacketConn(srv): %v", err)
	}

	// Drain attempt 1 packets silently for 220ms so attempt 1 times out at 150ms,
	// then start a real DTLS server on the SAME srvWrap for attempt 2.
	srvErrCh := make(chan error, 1)
	go func() {
		// Drop incoming datagrams until attempt 1 expires.
		dropUntil := time.Now().Add(220 * time.Millisecond)
		buf := make([]byte, 2048)
		for time.Now().Before(dropUntil) {
			_ = srvWrap.SetReadDeadline(dropUntil)
			_, _, _ = srvWrap.ReadFrom(buf)
		}
		_ = srvWrap.SetReadDeadline(time.Time{})

		cert, cerr := selfsign.GenerateSelfSigned()
		if cerr != nil {
			srvErrCh <- cerr
			return
		}
		srvConn, serr := dtls.Server(srvWrap, peer, &dtls.Config{
			Certificates:          []tls.Certificate{cert},
			ExtendedMasterSecret:  dtls.RequireExtendedMasterSecret,
			CipherSuites:          []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
		})
		if serr != nil {
			srvErrCh <- serr
			return
		}
		defer srvConn.Close()
		hsCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if herr := srvConn.HandshakeContext(hsCtx); herr != nil {
			srvErrCh <- herr
			return
		}
		// Echo one payload byte to confirm data flows over the retried DTLS conn.
		msg := make([]byte, 64)
		n, rerr := srvConn.Read(msg)
		if rerr != nil {
			srvErrCh <- rerr
			return
		}
		_, werr := srvConn.Write(msg[:n])
		srvErrCh <- werr
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dconn, err := dialDTLSWrapA(ctx, cliWrap, peer)
	if err != nil {
		t.Fatalf("dialDTLSWrapA failed on retry: %v", err)
	}
	defer dconn.Close()

	if _, err := dconn.Write([]byte("ping")); err != nil {
		t.Fatalf("dconn.Write: %v", err)
	}
	reply := make([]byte, 16)
	_ = dconn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := dconn.Read(reply)
	if err != nil {
		t.Fatalf("dconn.Read: %v", err)
	}
	if string(reply[:n]) != "ping" {
		t.Fatalf("expected echo 'ping', got %q", string(reply[:n]))
	}
	if serr := <-srvErrCh; serr != nil {
		t.Fatalf("server error: %v", serr)
	}
}

// TestBrokerParallelBootstrapUsesFastestConn verifies that turn-broker mode
// starts all NumConns workers concurrently so a slow/failing conn 0 does not
// block bootstrap when another relay succeeds.
func TestBrokerParallelBootstrapUsesFastestConn(t *testing.T) {
	lease := BrokerLease{
		LeaseID:    "lease-parallel",
		Provider:   "max",
		Username:   "1796245000:123",
		Credential: "secret",
		Servers: []string{
			"155.212.193.10:19302",
			"155.212.197.11:19302",
			"155.212.199.12:19302",
		},
		Streams: 3,
	}
	p := NewProxy(Config{
		PeerAddr:      "127.0.0.1:56000",
		UseWrapA:      true,
		WrapAPassword: "test-pass",
		NumConns:      3,
		BrokerLease:   &lease,
	})
	defer p.Stop()

	var started [3]atomic.Bool
	p.sessionHook = func(ctx context.Context, connIdx int) error {
		started[connIdx].Store(true)
		if connIdx == 0 {
			// Simulate a slow/broken conn 0 that would stall serial bootstrap.
			<-ctx.Done()
			return errors.New("conn 0 stalled")
		}
		if connIdx == 1 {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}

	done := make(chan error, 1)
	go func() { done <- p.startConnections() }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("startConnections returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("startConnections blocked on slow conn 0 instead of racing broker conns in parallel")
	}
	if !started[0].Load() || !started[1].Load() {
		t.Fatalf("expected concurrent launch of conn 0 and conn 1")
	}
}

// TestWakeHealthCheckImmediateReconnectOnExpiredAlloc verifies that when a
// live TURN allocation has expired on the wall clock (e.g. after Doze paused
// monotonic timers), WakeHealthCheck triggers ForceReconnect immediately.
func TestWakeHealthCheckImmediateReconnectOnExpiredAlloc(t *testing.T) {
	lease := BrokerLease{
		LeaseID:    "lease-wake-exp",
		Provider:   "max",
		Username:   "1796245000:123",
		Credential: "secret",
		Servers:    []string{"155.212.193.10:19302"},
		Streams:    1,
	}
	p := NewProxy(Config{
		PeerAddr:      "127.0.0.1:56000",
		UseWrapA:      true,
		WrapAPassword: "test-pass",
		NumConns:      1,
		BrokerLease:   &lease,
	})
	defer p.Stop()
	p.sessionHook = func(ctx context.Context, connIdx int) error {
		<-ctx.Done()
		return ctx.Err()
	}

	p.activeConns.Store(1)
	// Mark conn 0 allocation as expired 5 seconds ago on wall clock.
	p.connAllocUntil[0].Store(wallClock().Add(-5 * time.Second).Unix())
	before := p.reconnects.Load()

	p.WakeHealthCheck()

	if got := p.reconnects.Load(); got != before+1 {
		t.Fatalf("expected immediate ForceReconnect on expired allocation (reconnects %d -> %d)", before, got)
	}
}

// TestWakeHealthCheckPostWakeVerifyDetectsDeadWrapATunnel verifies that the
// one-shot post-wake check forces reconnect when apps transmit >1KB after wake
// with zero downlink RX, and does NOT reconnect when downlink RX arrives.
func TestWakeHealthCheckPostWakeVerifyDetectsDeadWrapATunnel(t *testing.T) {
	origDelay := postWakeVerifyDelay
	postWakeVerifyDelay = 120 * time.Millisecond
	t.Cleanup(func() { postWakeVerifyDelay = origDelay })

	lease := BrokerLease{
		LeaseID:    "lease-wake-verify",
		Provider:   "max",
		Username:   "1796245000:123",
		Credential: "secret",
		Servers:    []string{"155.212.193.10:19302"},
		Streams:    1,
	}
	p := NewProxy(Config{
		PeerAddr:      "127.0.0.1:56000",
		UseWrapA:      true,
		WrapAPassword: "test-pass",
		NumConns:      1,
		BrokerLease:   &lease,
	})
	defer p.Stop()
	p.sessionHook = func(ctx context.Context, connIdx int) error {
		<-ctx.Done()
		return ctx.Err()
	}

	p.activeConns.Store(1)
	p.connAllocUntil[0].Store(wallClock().Add(8 * time.Minute).Unix())
	p.lastRecvTime.Store(wallClock().Unix())

	// Case 1: healthy tunnel — both TX and RX advance after wake -> no reconnect.
	p.WakeHealthCheck()
	p.txBytes.Add(2048)
	p.rxBytes.Add(512)
	time.Sleep(220 * time.Millisecond)
	if got := p.reconnects.Load(); got != 0 {
		t.Fatalf("expected 0 reconnects for healthy tunnel after wake, got %d", got)
	}

	// Case 2: dead tunnel — TX > 1KB after wake, 0 RX -> must ForceReconnect.
	p.WakeHealthCheck()
	p.txBytes.Add(2048)
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && p.reconnects.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := p.reconnects.Load(); got != 1 {
		t.Fatalf("expected 1 ForceReconnect for blackholed tunnel after wake, got %d", got)
	}
}

// TestWrapASessionWaitsForTURNReadyBeforeDTLSTimeout verifies that a slow TURN
// Allocate (e.g. UDP timeout + slow TCP Allocate on restricted mobile networks)
// does not burn the WRAP-A DTLS handshake timeout budget before the relay has
// completed Allocate + CreatePermission.
func TestWrapASessionWaitsForTURNReadyBeforeDTLSTimeout(t *testing.T) {
	origTimeouts := wrapADTLSAttemptTimeouts
	// Total DTLS budget (800ms across 2 attempts) is intentionally shorter than
	// the 1s TURN Allocate hold below; without waiting on leg.ready, both DTLS
	// attempts would expire before TURN even responds.
	wrapADTLSAttemptTimeouts = [2]time.Duration{400 * time.Millisecond, 400 * time.Millisecond}
	t.Cleanup(func() { wrapADTLSAttemptTimeouts = origTimeouts })

	tap := newPermissionMutingTap(t, loopbackTURN(t), true, false)
	lease := BrokerLease{
		LeaseID:    "lease-slow-alloc",
		Provider:   "max",
		Username:   "u",
		Credential: "pw",
		Servers:    []string{tap.addr()},
		Streams:    1,
	}
	p := NewProxy(Config{
		PeerAddr:      "127.0.0.1:1",
		UseUDP:        false,
		UseWrapA:      true,
		WrapAPassword: "slow-alloc-pass",
		DeviceID:      "slow-alloc-dev",
		NumConns:      1,
		BrokerLease:   &lease,
	})
	t.Cleanup(p.cancel)
	p.peer = wrapAPeer(t, p.wrapAKey, wrapAConfig())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	readyCh := make(chan struct{}, 1)
	doneCh := make(chan error, 1)
	go func() {
		signaled := false
		doneCh <- p.runWrapASession(ctx, "", readyCh, &signaled, 0)
	}()

	// Wait until TURN Allocate bytes are sent, then hold the answer longer than
	// the combined DTLS attempt timeouts before releasing the relay.
	select {
	case <-tap.requested:
	case err := <-doneCh:
		t.Fatalf("runWrapASession ended before TURN Allocate was sent: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TURN Allocate request")
	}
	time.Sleep(1000 * time.Millisecond)
	tap.release()

	select {
	case <-readyCh:
		cancel()
		<-doneCh
	case err := <-doneCh:
		t.Fatalf("runWrapASession failed instead of waiting for TURN ready before DTLS timeout: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for WRAP-A session to establish after TURN release")
	}
}
