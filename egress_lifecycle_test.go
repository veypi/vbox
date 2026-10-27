package vbox

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

func TestEgressConcurrentAcquireAndSnapshotIsolation(t *testing.T) {
	snapshot := NetRuleSet{Rules: []NetRule{{HostPort: "127.0.0.1:12345", Allow: true}}, Default: false}
	const count = 8
	leases := make([]*egressLease, count)
	errs := make([]error, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range leases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			leases[i], errs[i] = acquireEgressEndpoint(t.Context(), snapshot)
		}()
	}
	close(start)
	wg.Wait()
	for i, lease := range leases {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if i > 0 && lease.endpoint == leases[0].endpoint {
			t.Fatal("concurrent process acquires shared an endpoint")
		}
		if i > 0 && lease.endpoint.token == leases[0].endpoint.token {
			t.Fatal("concurrent process acquires shared endpoint credentials")
		}
	}
	snapshot.Rules[0].Allow = false
	if !leases[0].endpoint.dialer.policy.Rules[0].Allow {
		t.Fatal("caller mutation changed the acquired policy snapshot")
	}
	for _, lease := range leases {
		lease.release()
	}
}

func TestEgressAcquireHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	lease, err := acquireEgressEndpoint(ctx, NetRuleSet{Default: false})
	if err != context.Canceled {
		if lease != nil {
			lease.release()
		}
		t.Fatalf("acquire error=%v, want context.Canceled", err)
	}
}

func TestEgressTunnelLimitsArePerProcess(t *testing.T) {
	first, err := acquireEgressEndpoint(t.Context(), NetRuleSet{Default: false})
	if err != nil {
		t.Fatal(err)
	}
	defer first.release()
	second, err := acquireEgressEndpoint(t.Context(), NetRuleSet{Default: false})
	if err != nil {
		t.Fatal(err)
	}
	defer second.release()

	for i := 0; i < maxEgressTunnels; i++ {
		if !first.endpoint.acquireTunnel() {
			t.Fatalf("first endpoint tunnel %d was rejected", i)
		}
	}
	if first.endpoint.acquireTunnel() {
		first.endpoint.releaseTunnel()
		t.Fatal("first endpoint accepted a tunnel above its limit")
	}
	if !second.endpoint.acquireTunnel() {
		t.Fatal("first endpoint exhausted the second endpoint's tunnel quota")
	}
	second.endpoint.releaseTunnel()
	for i := 0; i < maxEgressTunnels; i++ {
		first.endpoint.releaseTunnel()
	}
}

func TestEgressCloseInterruptsTunnel(t *testing.T) {
	address, echoDone := startEchoServer(t)
	endpoint := newTestEgress(t, address, "")
	conn, err := net.Dial("tcp", endpoint.socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := socks5ClientHandshake(conn, address, "vbox", endpoint.token); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		_ = endpoint.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("endpoint Close blocked on an active tunnel")
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatal("client tunnel remained readable after endpoint Close")
	}
	_ = conn.Close()
	select {
	case <-echoDone:
	case <-time.After(2 * time.Second):
		t.Fatal("remote tunnel was not closed")
	}
}
