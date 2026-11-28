//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/dns"
	D "github.com/miekg/dns"
)

type tailscaleTestResolver struct {
	resolver.Resolver
	ips      []netip.Addr
	err      error
	calls    int
	onLookup func()
}

func (r *tailscaleTestResolver) Invalid() bool { return true }
func (r *tailscaleTestResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	r.calls++
	if r.onLookup != nil {
		r.onLookup()
	}
	return r.ips, r.err
}
func (r *tailscaleTestResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.LookupIP(ctx, host)
}

func TestTailscaleBootstrapDNS(t *testing.T) {
	fake := netip.MustParseAddr("198.18.0.4")
	real := netip.MustParseAddr("192.200.0.111")
	private := netip.MustParseAddr("10.0.0.7")
	lookupErr := errors.New("configured DNS unavailable")
	for _, tt := range []struct {
		name                    string
		primary, fallback       []netip.Addr
		primaryErr, fallbackErr error
		want                    []netip.Addr
		wantErr                 error
		fallbackCalls           int
	}{
		{name: "real unchanged", primary: []netip.Addr{real}, want: []netip.Addr{real}},
		{name: "private headscale preserved", primary: []netip.Addr{private}, want: []netip.Addr{private}},
		{name: "fake primary uses configured upstream", primary: []netip.Addr{fake}, fallback: []netip.Addr{real}, want: []netip.Addr{real}, fallbackCalls: 1},
		{name: "mixed primary excludes fake", primary: []netip.Addr{fake, real}, want: []netip.Addr{real}},
		{name: "mapped fake rejected", primary: []netip.Addr{netip.MustParseAddr("::ffff:198.18.0.4")}, fallback: []netip.Addr{real}, want: []netip.Addr{real}, fallbackCalls: 1},
		{name: "both fake fail without recursion", primary: []netip.Addr{fake}, fallback: []netip.Addr{fake}, wantErr: resolver.ErrIPNotFound, fallbackCalls: 1},
		{name: "mixed fallback excludes fake", primary: []netip.Addr{fake}, fallback: []netip.Addr{fake, real}, want: []netip.Addr{real}, fallbackCalls: 1},
		{name: "empty fallback", primary: []netip.Addr{fake}, wantErr: resolver.ErrIPNotFound, fallbackCalls: 1},
		{name: "invalid primary uses fallback", primary: []netip.Addr{{}}, fallback: []netip.Addr{real}, want: []netip.Addr{real}, fallbackCalls: 1},
		{name: "invalid fallback rejected", primary: []netip.Addr{fake}, fallback: []netip.Addr{{}}, wantErr: resolver.ErrIPNotFound, fallbackCalls: 1},
		{name: "fallback error preserved", primary: []netip.Addr{fake}, fallbackErr: lookupErr, wantErr: lookupErr, fallbackCalls: 1},
		{name: "primary error does not bypass DNS policy", primaryErr: lookupErr, wantErr: lookupErr},
		{name: "empty primary", wantErr: resolver.ErrIPNotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			primary := &tailscaleTestResolver{ips: tt.primary, err: tt.primaryErr}
			fallback := &tailscaleTestResolver{ips: tt.fallback, err: tt.fallbackErr}
			got, err := lookupTailscaleIP(context.Background(), "controlplane.tailscale.test", primary, fallback)
			if !errors.Is(err, tt.wantErr) || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, %v; want %v, %v", got, err, tt.want, tt.wantErr)
			}
			if primary.calls != 1 || fallback.calls != tt.fallbackCalls {
				t.Fatalf("lookup counts primary=%d fallback=%d", primary.calls, fallback.calls)
			}
		})
	}
}

func TestTailscaleBootstrapCancellation(t *testing.T) {
	for _, cancelDuringLookup := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		primary := &tailscaleTestResolver{ips: []netip.Addr{netip.MustParseAddr("198.18.0.4")}}
		fallback := &tailscaleTestResolver{}
		if cancelDuringLookup {
			primary.onLookup = cancel
		} else {
			cancel()
		}
		_, err := lookupTailscaleIP(ctx, "controlplane.tailscale.test", primary, fallback)
		cancel()
		if !errors.Is(err, context.Canceled) || fallback.calls != 0 {
			t.Fatalf("got error %v with %d fallback calls", err, fallback.calls)
		}
	}
}

type tailscaleTestEnhancer struct{ resolver.Enhancer }

func (tailscaleTestEnhancer) IsFakeIP(ip netip.Addr) bool {
	return netip.MustParsePrefix("203.0.113.0/24").Contains(ip) || netip.MustParsePrefix("fc00::/18").Contains(ip)
}

func TestTailscaleBootstrapCustomFakePools(t *testing.T) {
	previous := resolver.DefaultHostMapper
	resolver.DefaultHostMapper = tailscaleTestEnhancer{}
	t.Cleanup(func() { resolver.DefaultHostMapper = previous })
	ips := []netip.Addr{
		netip.MustParseAddr("203.0.113.8"), netip.MustParseAddr("fc00::8"),
		netip.MustParseAddr("fd7a:115c:a1e0::1"), netip.MustParseAddr("2001:db8::1"),
	}
	if got := tailscaleRealIPs(ips); !reflect.DeepEqual(got, ips[2:]) {
		t.Fatalf("custom fake pools not excluded, or real IPv6 lost: %v", got)
	}
}

// Reproduce the subscription's localhost DNS topology using actual UDP DNS
// servers and Mihomo resolvers, not just mocked lookup results.
func TestTailscaleBootstrapLocalFakeDNS(t *testing.T) {
	startDNS := func(answer string) string {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &D.Server{PacketConn: pc, Handler: D.HandlerFunc(func(w D.ResponseWriter, req *D.Msg) {
			reply := new(D.Msg)
			reply.SetReply(req)
			if len(req.Question) > 0 && req.Question[0].Qtype == D.TypeA {
				reply.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: req.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60}, A: net.ParseIP(answer)}}
			}
			_ = w.WriteMsg(reply)
		})}
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = server.ActivateAndServe() }()
		<-ready
		t.Cleanup(func() { _ = server.Shutdown() })
		return pc.LocalAddr().String()
	}
	r := dns.NewResolver(dns.Config{
		Main:        []dns.NameServer{{Net: "udp", Addr: startDNS("192.200.0.111")}},
		ProxyServer: []dns.NameServer{{Net: "udp", Addr: startDNS("198.18.0.4")}},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	old, err := resolver.LookupIPWithResolver(ctx, "controlplane.tailscale.test", r.ProxyResolver)
	if err != nil || len(old) != 1 || old[0].String() != "198.18.0.4" {
		t.Fatalf("fixture did not reproduce original failure: %v, %v", old, err)
	}
	got, err := lookupTailscaleIP(ctx, "controlplane.tailscale.test", r.ProxyResolver, r)
	if err != nil || len(got) != 1 || got[0].String() != "192.200.0.111" {
		t.Fatalf("bootstrap did not recover a real IP: %v, %v", got, err)
	}
}
