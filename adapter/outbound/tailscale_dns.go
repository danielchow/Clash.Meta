//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/log"
)

// Also recognize the standard fake-IP range before the DNS enhancer is installed
// (tsnet may start while a profile is being applied), or after a pool change.
var tailscaleFakeIPv4 = netip.MustParsePrefix("198.18.0.0/15")

func tailscaleRealIPs(ips []netip.Addr) []netip.Addr {
	real := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsValid() && !tailscaleFakeIPv4.Contains(ip) && !resolver.IsFakeIP(ip) {
			real = append(real, ip)
		}
	}
	return real
}

// tsnet's underlay dials resolved IPs directly, outside Mihomo's fake-IP
// translation. Some subscriptions point proxy-server-nameserver at the local
// fake-IP DNS listener. Do not feed those synthetic addresses to tsnet: use the
// configured normal resolver, which queries upstream DNS without the listener's
// fake-IP middleware. Never introduce an external/public DNS override here.
func lookupTailscaleIP(ctx context.Context, host string, primary, fallback resolver.Resolver) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ips, err := resolver.LookupIPWithResolver(ctx, host, primary)
	if err != nil {
		return nil, err
	}
	real := tailscaleRealIPs(ips)
	if len(real) > 0 {
		return real, nil
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("Tailscale bootstrap DNS for %s: %w", host, resolver.ErrIPNotFound)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	log.Warnln("[Tailscale] bootstrap DNS for %s returned synthetic addresses %v; retrying configured upstream resolver", host, ips)
	ips, err = resolver.LookupIPWithResolver(ctx, host, fallback)
	if err != nil {
		return nil, fmt.Errorf("Tailscale bootstrap DNS fallback for %s: %w", host, err)
	}
	real = tailscaleRealIPs(ips)
	if len(real) == 0 {
		return nil, fmt.Errorf("Tailscale bootstrap DNS for %s: no real addresses after fake-IP fallback: %w", host, resolver.ErrIPNotFound)
	}
	return real, nil
}
