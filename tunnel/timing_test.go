package tunnel

import (
	"context"
	"net"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

const timingProxyName = "timing-test"

type timingConn struct {
	N.ExtendedConn
	C.Connection
}

func (timingConn) Chains() C.Chain           { return C.Chain{timingProxyName} }
func (timingConn) ProviderChains() C.Chain   { return nil }
func (timingConn) RemoteDestination() string { return "" }

type timingProxy struct {
	C.Proxy
	conn C.Conn
	err  error
}

func (p timingProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return p.conn, p.err
}

func (timingProxy) Name() string        { return timingProxyName }
func (timingProxy) Type() C.AdapterType { return C.Direct }

func TestTCPReportsDialTiming(t *testing.T) {
	prevStatus, prevProxies, prevProviders := Status(), Proxies(), Providers()
	prevRequest, prevFailure := statistic.DefaultRequestNotify, DefaultDialFailureNotify
	t.Cleanup(func() {
		status.Store(prevStatus)
		UpdateProxies(prevProxies, prevProviders)
		statistic.DefaultRequestNotify, DefaultDialFailureNotify = prevRequest, prevFailure
	})
	OnRunning()
	metadata := func() *C.Metadata {
		return &C.Metadata{Type: C.INNER, NetWork: C.TCP, Host: "example.test", DstPort: 443, SpecialProxy: timingProxyName}
	}
	requireDialTiming := func(t *testing.T, timing *statistic.ConnectionTiming) {
		t.Helper()
		if timing == nil || timing.Accepted.IsZero() || timing.Routed == nil || timing.DialStart == nil || timing.DialEnd == nil {
			t.Fatalf("missing timing: %+v", timing)
		}
		if *timing.Routed < 0 || *timing.DialStart < *timing.Routed || *timing.DialEnd < *timing.DialStart {
			t.Fatalf("out of order: routed=%d dialStart=%d dialEnd=%d", *timing.Routed, *timing.DialStart, *timing.DialEnd)
		}
	}
	t.Run("connected", func(t *testing.T) {
		var info *statistic.TrackerInfo
		statistic.DefaultRequestNotify = func(tracker statistic.Tracker) { info = tracker.Info() }
		out, peer := net.Pipe()
		_ = peer.Close()
		outbound := timingConn{ExtendedConn: N.NewExtendedConn(out)}
		UpdateProxies(map[string]C.Proxy{timingProxyName: timingProxy{conn: outbound}}, nil)
		conn, client := net.Pipe()
		_ = client.Close()
		Tunnel.HandleTCPConn(conn, metadata())
		if info == nil {
			t.Fatal("connection was not tracked")
		}
		requireDialTiming(t, info.Timing)
		if end := info.End(); end == nil || end.Reason != "finished" || end.EndedAt.Before(info.Start) {
			t.Fatalf("unexpected end: %+v", end)
		}
	})
	t.Run("failed", func(t *testing.T) {
		var timing *statistic.ConnectionTiming
		var failedAt time.Time
		DefaultDialFailureNotify = func(_ *C.Metadata, _ C.Rule, _ C.Proxy, _ error, observed *statistic.ConnectionTiming, endedAt time.Time) {
			timing, failedAt = observed, endedAt
		}
		UpdateProxies(map[string]C.Proxy{timingProxyName: timingProxy{err: resolver.ErrIPNotFound}}, nil)
		conn, client := net.Pipe()
		_ = client.Close()
		Tunnel.HandleTCPConn(conn, metadata())
		requireDialTiming(t, timing)
		if failedAt.Sub(timing.Accepted).Microseconds() != *timing.DialEnd {
			t.Fatalf("failure time %v does not match dial end", failedAt)
		}
	})
}
