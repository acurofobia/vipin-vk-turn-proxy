package proxy

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestProtectedDialRejectsFailedProtection(t *testing.T) {
	denied := errors.New("protect denied")
	called := false
	SetPhysicalNetwork(func(int32) error { called = true; return denied }, func(string) ([]string, error) { return []string{"127.0.0.1"}, nil })
	defer SetPhysicalNetwork(nil, nil)
	conn, err := dialPhysical(context.Background(), "tcp", "private-test.invalid:9", time.Second)
	if conn != nil || !errors.Is(err, denied) || !called {
		t.Fatalf("conn=%v err=%v called=%v", conn, err, called)
	}
}

func TestPhysicalResolverAndSocketShutdown(t *testing.T) {
	server, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, e := server.Accept()
		if e == nil {
			accepted <- c
		}
	}()
	resolved := false
	SetPhysicalNetwork(func(int32) error { return nil }, func(host string) ([]string, error) {
		resolved = host == "physical.invalid"
		return []string{"127.0.0.1"}, nil
	})
	defer SetPhysicalNetwork(nil, nil)
	_, port, _ := net.SplitHostPort(server.Addr().String())
	conn, err := dialPhysical(context.Background(), "tcp", "physical.invalid:"+port, time.Second)
	if err != nil || !resolved {
		t.Fatalf("resolved=%v err=%v", resolved, err)
	}
	peer := <-accepted
	defer peer.Close()
	ClosePhysicalSockets()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("stop did not close transport socket")
	}
	_ = conn.Close()
}

func TestInconsistentProvisionCancelsProxy(t *testing.T) {
	p := NewProxy(Config{NumConns: 1, UseWrapA: true, WrapAPassword: "test", DeviceID: "test"})
	defer p.Stop()
	first := &WrapAProvision{Address: "10.66.66.2/32", PrivateKeyHex: "a", PeerPublicKeyHex: "b", MTU: 1280, KeepaliveSec: 25}
	if err := p.storeWrapAProvision(first); err != nil {
		t.Fatal(err)
	}
	changed := *first
	changed.Address = "10.66.66.3/32"
	if err := p.storeWrapAProvision(&changed); err == nil || !p.Stopped() {
		t.Fatal("inconsistent provision was accepted")
	}
}

func TestStopWaitsForWorkersAndRejectsLateWorkers(t *testing.T) {
	p := NewProxy(Config{NumConns: 1})
	release := make(chan struct{})
	started := make(chan struct{})
	p.startWorker(func() { close(started); <-release })
	<-started
	stopped := make(chan struct{})
	go func() { p.Stop(); close(stopped) }()
	<-p.ctx.Done()
	select {
	case <-stopped:
		t.Fatal("stop completed while worker was alive")
	default:
	}
	var late atomic.Bool
	p.startWorker(func() { late.Store(true) })
	close(release)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stop did not finish after worker release")
	}
	if late.Load() {
		t.Fatal("late worker started after stop")
	}
}

func TestPhysicalSamplerTracksReplacementAndShutdown(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	SetPhysicalNetwork(nil, nil)
	defer SetPhysicalNetwork(nil, nil)
	s := newSockStats()
	dial := func() net.Conn {
		c, err := dialPhysical(context.Background(), "tcp4", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		s.register(0, c)
		return c
	}
	old := dial()
	next := dial()
	_ = old.Close()
	if s.conns[0] == nil || s.conns[0].LocalAddr().String() != next.LocalAddr().String() {
		t.Fatal("late close removed the replacement socket")
	}
	ClosePhysicalSockets()
	s.register(0, next)
	if len(s.conns) != 0 {
		t.Fatal("closed physical socket still registered")
	}
}

func TestTURNOverrideResolutionUsesPhysicalNetwork(t *testing.T) {
	SetPhysicalNetwork(nil, func(host string) ([]string, error) {
		if host != "relay.physical.invalid" {
			t.Fatalf("unexpected hostname %q", host)
		}
		return []string{"192.0.2.41"}, nil
	})
	defer SetPhysicalNetwork(nil, nil)
	got := ResolveTURNServers(context.Background(), []string{"relay.physical.invalid:3478"}, nil)
	if len(got) != 1 || got[0] != "192.0.2.41:3478" {
		t.Fatalf("relay resolution bypassed physical network: %v", got)
	}
}

func TestNetworkChangedDetachesSocketsForDeallocAndClosePhysicalClosesDraining(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			accepted <- c
		}
	}()
	SetPhysicalNetwork(nil, nil)
	defer SetPhysicalNetwork(nil, nil)
	conn, err := dialPhysical(context.Background(), "tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	peer := <-accepted
	defer peer.Close()

	p := NewProxy(Config{NumConns: 1})
	defer p.Stop()
	p.firstSessionUp.Store(true)
	canceled := make(chan struct{}, 1)
	p.beginConnSession(0, func() {
		select {
		case canceled <- struct{}{}:
		default:
		}
	})

	p.NetworkChanged()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("NetworkChanged did not cancel active session immediately")
	}
	// Detached socket stays open during the deallocate window so Refresh(0) can leave.
	if _, err := conn.Write([]byte("r")); err != nil {
		t.Fatalf("detached socket closed before deallocate window: %v", err)
	}
	// Explicit shutdown still force-closes draining sockets immediately.
	ClosePhysicalSockets()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 8)
	if n, err := peer.Read(buf); err == nil && n > 0 {
		if _, err2 := peer.Read(buf); err2 == nil {
			t.Fatal("ClosePhysicalSockets did not close draining socket")
		}
	}
}
