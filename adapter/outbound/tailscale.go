//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface/anet"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"

	ts "github.com/metacubex/tailscale"
	"github.com/metacubex/tailscale/client/local"
	"github.com/metacubex/tailscale/client/tailscale/apitype"
	"github.com/metacubex/tailscale/envknob"
	_ "github.com/metacubex/tailscale/feature/taildrop"
	"github.com/metacubex/tailscale/hostinfo"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsnet"
	D "github.com/miekg/dns"
	"github.com/samber/lo"
)

var (
	errTailscaleClosed     = errors.New("tailscale outbound closed")
	errTailscaleNotStarted = errors.New("tailscale outbound not started")

	tailscaleStateOwnersMu sync.Mutex
	tailscaleStateOwners   = map[string]*Tailscale{}

	tailscaleTunGeneration atomic.Uint64

	taildropExportNotifyMu sync.RWMutex
	taildropExportNotify   func(TaildropExportEvent)
)

type TaildropExportEvent struct {
	ProxyName string
	FileName  string
	Path      string
	Size      int64
	Err       error
}

func SetTaildropExportNotify(fn func(TaildropExportEvent)) {
	taildropExportNotifyMu.Lock()
	taildropExportNotify = fn
	taildropExportNotifyMu.Unlock()
}

func emitTaildropExportEvent(ev TaildropExportEvent) {
	taildropExportNotifyMu.RLock()
	fn := taildropExportNotify
	taildropExportNotifyMu.RUnlock()
	if fn != nil {
		fn(ev)
	}
}

// MarkTailscaleTunStarted increments the TUN generation counter so a Tailscale
// outbound finishing server.Start concurrently with VPN activation triggers a
// post-start Rebind+ReSTUN over the newly protected sockets.
func MarkTailscaleTunStarted() {
	tailscaleTunGeneration.Add(1)
}

func isExcludedTailscaleInterface(name string) bool {
	return strings.HasPrefix(name, "tun") || name == "FlClash"
}

type Tailscale struct {
	*Base
	server      *tsnet.Server
	dnsResolver *dns.Resolver
	option      TailscaleOption
	stateKey    string
	ctx         context.Context
	cancel      context.CancelFunc
	startOnce   sync.Once
	startErr    error

	receiverOnce sync.Once

	backendInitOnce sync.Once
	backendInitCh   chan struct{}
	backendInitErr  error

	serverStarted atomic.Bool

	closeOnce sync.Once
	closeErr  error
	doneCh    chan struct{}

	unregisterDNSResolver func()
}

type TailscaleOption struct {
	BasicOption
	Name       string `proxy:"name"`
	Hostname   string `proxy:"hostname,omitempty"`
	AuthKey    string `proxy:"auth-key,omitempty"`
	ControlURL string `proxy:"control-url,omitempty"`
	StateDir   string `proxy:"state-dir,omitempty"`
	Ephemeral  bool   `proxy:"ephemeral,omitempty"`
	UDP        bool   `proxy:"udp,omitempty"`

	AcceptRoutes           *bool  `proxy:"accept-routes,omitempty"`
	ExitNode               string `proxy:"exit-node,omitempty"`
	ExitNodeAllowLANAccess *bool  `proxy:"exit-node-allow-lan-access,omitempty"`

	// DropDir, when set, enables Taildrop receiving: waiting files from the
	// taildrop extension inbox are exported to this directory and deleted from
	// the inbox. Note: linking feature/taildrop registers the receiver for
	// every tsnet backend in this process; DropDir only controls the export.
	DropDir string `proxy:"drop-dir,omitempty"`
}

func init() {
	hostinfo.RegisterHostinfoNewHook(func(hi *tailcfg.Hostinfo) {
		versionDotTxt := strings.TrimSpace(ts.VersionDotTxt)
		hi.IPNVersion = fmt.Sprintf("%s-%s-%s", versionDotTxt, C.MihomoName, C.Version)
	})
	envknob.SetNoLogsNoSupport()
	if runtime.GOOS == "android" { // Android SDK 30 no longer permits Go's net.Interfaces to work (Issue 2293)
		netmon.RegisterInterfaceGetter(func() (nif []netmon.Interface, err error) {
			log.Debugln("[Tailscale] InterfaceGetter: start, IsForceAnet: %v", anet.IsForceAnet())
			ifaces, err := anet.Interfaces()
			if err != nil {
				log.Warnln("[Tailscale] anet.Interfaces failed: %v", err)
				return nil, err
			}
			for _, iff := range ifaces {
				if isExcludedTailscaleInterface(iff.Name) {
					continue
				}
				addrs, err := anet.InterfaceAddrsByInterface(&iff)
				if err != nil {
					log.Warnln("[Tailscale] anet.InterfaceAddrsByInterface(%v) failed: %v", iff.Name, err)
					continue
				}
				nif = append(nif, netmon.Interface{
					Interface: &net.Interface{
						Index:        iff.Index,
						MTU:          iff.MTU,
						Name:         iff.Name,
						HardwareAddr: iff.HardwareAddr,
						Flags:        iff.Flags,
					},
					AltAddrs: addrs,
				})
			}

			log.Debugln("[Tailscale] InterfaceGetter: %v", lo.Map(nif, func(item netmon.Interface, index int) string {
				var addrs any
				addrs, err := item.Addrs()
				if err != nil {
					addrs = err
				}
				return fmt.Sprintf("{Name: %s, Addrs: %v, IsUp: %v, IsLoopback: %v}", item.Name, addrs, item.IsUp(), item.IsLoopback())
			}))
			return
		})
	}
}

func NewTailscale(option TailscaleOption) (*Tailscale, error) {
	if _, err := buildTailscaleMaskedPrefs(option); err != nil {
		return nil, err
	}
	if option.StateDir == "" {
		option.StateDir = "tailscale"
	}
	option.StateDir = C.Path.Resolve(option.StateDir)
	if !C.Path.IsSafePath(option.StateDir) {
		return nil, C.Path.ErrNotSafePath(option.StateDir)
	}
	if option.DropDir != "" {
		option.DropDir = C.Path.Resolve(option.DropDir)
		if !C.Path.IsSafePath(option.DropDir) {
			return nil, C.Path.ErrNotSafePath(option.DropDir)
		}
	}

	addr := option.ControlURL
	if addr == "" {
		addr = "tailscale"
	}
	ctx, cancel := context.WithCancel(context.Background())
	outbound := &Tailscale{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Tailscale,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:        option,
		stateKey:      filepath.Clean(option.StateDir),
		ctx:           ctx,
		cancel:        cancel,
		backendInitCh: make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	outbound.server = &tsnet.Server{
		Dir:        option.StateDir,
		Hostname:   option.Hostname,
		AuthKey:    option.AuthKey,
		ControlURL: option.ControlURL,
		Ephemeral:  option.Ephemeral,
		SystemDialer: func(ctx context.Context, network, address string) (net.Conn, error) {
			log.Debugln("[Tailscale](%s) SystemDialer: start dial %s %s", option.Name, network, address)
			conn, err := outbound.dialer.DialContext(ctx, network, address)
			log.Debugln("[Tailscale](%s) SystemDialer: finish dial %s %s, err: %v", option.Name, network, address, err)
			return conn, err
		},
		SystemPacketListener: func(ctx context.Context, network, address string) (net.PacketConn, error) {
			log.Debugln("[Tailscale](%s) SystemPacketListener: start listen %s %s", option.Name, network, address)
			pc, err := outbound.dialer.ListenPacket(ctx, network, address, netip.AddrPort{})
			log.Debugln("[Tailscale](%s) SystemPacketListener: finish listen %s %s, err: %v", option.Name, network, address, err)
			return pc, err
		},
		ExtraRootCAs: ca.GetCertPool(),
		LookupHook: func(ctx context.Context, host string) ([]netip.Addr, error) {
			log.Debugln("[Tailscale](%s) LookupHook: start lookup %s", option.Name, host)
			ips, err := lookupTailscaleIP(ctx, host, resolver.ProxyServerHostResolver, resolver.DefaultResolver)
			log.Debugln("[Tailscale](%s) LookupHook: finish lookup %s, ips: %v, err: %v", option.Name, host, ips, err)
			return ips, err
		},
		UserLogf: func(format string, args ...any) {
			log.Infoln("[Tailscale](%s) %s", option.Name, fmt.Sprintf(format, args...))
		},
		Logf: func(format string, args ...any) {
			if log.Level() > log.DEBUG {
				return
			}
			log.Debugln("[Tailscale](%s) %s", option.Name, fmt.Sprintf(format, args...))
		},
	}
	dnsTransport := tailscaleDNSTransport{tailscale: outbound}
	outbound.dnsResolver = dns.NewResolverFromClient(dnsTransport)
	outbound.unregisterDNSResolver = dns.RegisterTailscaleDnsClient(option.Name, dnsTransport)
	return outbound, nil
}

// StartReceiver starts the tsnet node in the background when Taildrop export is
// configured so incoming files arrive without prior outbound tailnet traffic.
// Callers invoke this only once the outbound is installed as active.
func (t *Tailscale) StartReceiver() {
	if t.option.DropDir == "" {
		return
	}
	t.StartBackground()
}

func (t *Tailscale) StartBackground() {
	t.receiverOnce.Do(func() {
		go func() {
			if err := t.start(); err != nil && t.ctx.Err() == nil {
				log.Warnln("[Tailscale](%s) start: %v", t.option.Name, err)
			}
		}()
	})
}

func (t *Tailscale) EnsureStarted(ctx context.Context) error {
	return t.ensureStarted(ctx)
}

func (t *Tailscale) StartError() error {
	select {
	case <-t.backendInitCh:
		return t.backendInitErr
	default:
		return nil
	}
}

func (t *Tailscale) LocalClient() (*local.Client, error) {
	if !t.serverStarted.Load() || t.ctx.Err() != nil {
		return nil, errTailscaleNotStarted
	}
	return t.server.LocalClient()
}

func (t *Tailscale) DropDir() string {
	return t.option.DropDir
}

func (t *Tailscale) acquireStateDir() error {
	for {
		tailscaleStateOwnersMu.Lock()
		if t.ctx.Err() != nil {
			tailscaleStateOwnersMu.Unlock()
			return errTailscaleClosed
		}
		prev := tailscaleStateOwners[t.stateKey]
		if prev == nil || prev == t {
			tailscaleStateOwners[t.stateKey] = t
			tailscaleStateOwnersMu.Unlock()
			return nil
		}
		tailscaleStateOwnersMu.Unlock()

		// Close asynchronously so rapid reloads (t1 -> t2 -> t3) unblock t2
		// immediately if t2 is itself canceled while waiting for t1.
		go func(old *Tailscale) { _ = old.Close() }(prev)
		select {
		case <-prev.doneCh:
		case <-t.ctx.Done():
			return errTailscaleClosed
		}
	}
}

func (t *Tailscale) releaseStateDir() {
	tailscaleStateOwnersMu.Lock()
	if tailscaleStateOwners[t.stateKey] == t {
		delete(tailscaleStateOwners, t.stateKey)
	}
	tailscaleStateOwnersMu.Unlock()
}

func (t *Tailscale) start() error {
	t.startOnce.Do(func() {
		if err := t.acquireStateDir(); err != nil {
			t.startErr = err
			t.setBackendInitialized(err)
			return
		}
		gen := tailscaleTunGeneration.Load()
		if err := t.server.Start(); err != nil {
			t.releaseStateDir()
			t.startErr = err
			t.setBackendInitialized(err)
			return
		}
		t.serverStarted.Store(true)
		if tailscaleTunGeneration.Load() != gen && t.ctx.Err() == nil {
			t.server.NotifyNetworkChanged("tun-started")
		}
		ctx, cancel := context.WithTimeout(t.ctx, 30*time.Second)
		defer cancel()
		if err := t.applyPrefs(ctx); err != nil {
			t.startErr = err
			t.setBackendInitialized(err)
			return
		}
		go t.watchBackendState()
		if t.option.DropDir != "" {
			go t.drainTaildrop()
		}
	})
	return t.startErr
}

func (t *Tailscale) ResetNetwork() {
	t.NotifyNetworkChanged("network-reset")
}

func (t *Tailscale) NotifyNetworkChanged(reason string) {
	if !t.serverStarted.Load() || t.ctx.Err() != nil {
		return
	}
	t.server.NotifyNetworkChanged(reason)
}

func (t *Tailscale) InjectNetmonEvent() {
	if !t.serverStarted.Load() || t.ctx.Err() != nil {
		return
	}
	t.server.InjectNetmonEvent()
}

func (t *Tailscale) ensureStarted(ctx context.Context) error {
	if err := t.start(); err != nil {
		return err
	}
	return t.waitBackendInitialized(ctx)
}

func (t *Tailscale) watchBackendState() {
	lc, err := t.server.LocalClient()
	if err != nil {
		t.setBackendInitialized(err)
		return
	}
	watcher, err := lc.WatchIPNBus(t.ctx, ipn.NotifyInitialState)
	if err != nil {
		t.setBackendInitialized(err)
		return
	}
	defer watcher.Close()

	backendInitialized := false
	exitNodeNeedsStatus := tailscaleExitNodeNeedsStatus(t.option)
	for {
		n, err := watcher.Next()
		if err != nil {
			t.setBackendInitialized(err)
			return
		}
		if n.State == nil {
			continue
		}

		if *n.State != ipn.NoState && !backendInitialized {
			t.setBackendInitialized(nil)
			backendInitialized = true
			if !exitNodeNeedsStatus {
				return
			}
		}
		if exitNodeNeedsStatus && *n.State == ipn.Running {
			if err := t.applyExitNodePrefs(t.ctx); err != nil {
				log.Warnln("[Tailscale](%s) set exit node failed: %v", t.Name(), err)
			}
			return
		}
	}
}

func (t *Tailscale) setBackendInitialized(err error) {
	t.backendInitOnce.Do(func() {
		t.backendInitErr = err
		close(t.backendInitCh)
	})
}

func (t *Tailscale) waitBackendInitialized(ctx context.Context) error {
	select {
	case <-t.backendInitCh:
		return t.backendInitErr
	case <-ctx.Done():
		return ctx.Err()
	case <-t.ctx.Done():
		return t.ctx.Err()
	}
}

func (t *Tailscale) applyPrefs(ctx context.Context) error {
	mp, err := buildTailscaleMaskedPrefs(t.option)
	if err != nil {
		return err
	}
	if mp == nil {
		return nil
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return err
	}
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

func (t *Tailscale) applyExitNodePrefs(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	lc, err := t.server.LocalClient()
	if err != nil {
		return err
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{
		ExitNodeIPSet:   true,
		AutoExitNodeSet: true,
	}
	if t.option.ExitNodeAllowLANAccess != nil {
		mp.ExitNodeAllowLANAccess = *t.option.ExitNodeAllowLANAccess
		mp.ExitNodeAllowLANAccessSet = true
	}
	if err = mp.SetExitNodeIP(t.option.ExitNode, status); err != nil {
		return err
	}
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

func buildTailscaleMaskedPrefs(option TailscaleOption) (*ipn.MaskedPrefs, error) {
	var mp ipn.MaskedPrefs
	changed := false

	if option.AcceptRoutes != nil {
		mp.RouteAll = *option.AcceptRoutes
		mp.RouteAllSet = true
		changed = true
	}
	if option.ExitNode != "" {
		if autoExitNode, ok := ipn.ParseAutoExitNodeString(option.ExitNode); ok {
			mp.AutoExitNode = autoExitNode
			mp.AutoExitNodeSet = true
			mp.ExitNodeIPSet = true
			mp.ExitNodeIDSet = true
			changed = true
		}
	} else {
		mp.ExitNodeIPSet = true
		mp.ExitNodeIDSet = true
		mp.AutoExitNodeSet = true
		changed = true
	}
	if option.ExitNodeAllowLANAccess != nil && !tailscaleExitNodeNeedsStatus(option) {
		mp.ExitNodeAllowLANAccess = *option.ExitNodeAllowLANAccess
		mp.ExitNodeAllowLANAccessSet = true
		changed = true
	}
	if !changed {
		return nil, nil
	}
	return &mp, nil
}

func tailscaleExitNodeNeedsStatus(option TailscaleOption) bool {
	if option.ExitNode == "" {
		return false
	}
	_, ok := ipn.ParseAutoExitNodeString(option.ExitNode)
	return !ok
}

func (t *Tailscale) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	if err = t.ensureStarted(ctx); err != nil {
		return nil, err
	}
	netStack, err := t.server.Netstack(ctx)
	if err != nil {
		return nil, err
	}
	v4, v6 := t.server.TailscaleIPs()
	options := t.DialOptions()
	options = append(options, dialer.WithResolver(t.dnsResolver))
	options = append(options, dialer.WithNetDialer(dialer.NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dst, err := netip.ParseAddrPort(address) // the dialer will resolve the domain to ip
		if err != nil {
			return nil, err
		}
		src := v4
		if dst.Addr().Is6() {
			src = v6
		}
		tcpConn, err := netStack.DialContextTCPWithBind(ctx, src, dst)
		if err != nil {
			return nil, err
		}
		return tcpConn, nil
	})))
	var conn net.Conn
	conn, err = dialer.NewDialer(options...).DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("conn is nil")
	}
	return NewConn(conn, t), nil
}

func (t *Tailscale) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = t.ensureStarted(ctx); err != nil {
		return nil, err
	}
	if err = t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	v4, v6 := t.server.TailscaleIPs()
	src := v4
	if metadata.DstIP.Is6() {
		src = v6
	}
	pc, err := t.server.ListenPacket("udp", net.JoinHostPort(src.String(), "0"))
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errors.New("packetConn is nil")
	}
	return NewPacketConn(pc, t), nil
}

func (t *Tailscale) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if metadata.Host != "" {
		ip, err := resolveIPWithResolver(ctx, metadata.Host, t.prefer, t.dnsResolver)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

type tailscaleDNSTransport struct {
	tailscale *Tailscale
}

func (t tailscaleDNSTransport) Address() string {
	return "tailscale://" + t.tailscale.Name()
}

func (t tailscaleDNSTransport) ResetConnection() {}

func (t tailscaleDNSTransport) ExchangeContext(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	if len(msg.Question) == 0 {
		return nil, errors.New("should have one question at least")
	}
	if err := t.tailscale.ensureStarted(ctx); err != nil {
		return nil, err
	}
	q := msg.Question[0]
	qtypeName, ok := D.TypeToString[q.Qtype]
	if !ok {
		return nil, fmt.Errorf("unsupported query type: %d", q.Qtype)
	}
	lc, err := t.tailscale.server.LocalClient()
	if err != nil {
		return nil, err
	}
	response, _, err := lc.QueryDNS(ctx, q.Name, qtypeName)
	if err != nil {
		return nil, err
	}
	var responseMsg D.Msg
	if err = responseMsg.Unpack(response); err != nil {
		return nil, err
	}
	responseMsg.Id = msg.Id
	return &responseMsg, nil
}

func (t *Tailscale) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Tailscale) IsL3Protocol(metadata *C.Metadata) bool {
	return true
}

func (t *Tailscale) Close() error {
	t.closeOnce.Do(func() {
		defer close(t.doneCh)
		t.cancel()
		if t.unregisterDNSResolver != nil {
			t.unregisterDNSResolver()
		}
		t.startOnce.Do(func() {
			t.startErr = errTailscaleClosed
			t.setBackendInitialized(t.startErr)
		})
		if t.server != nil && t.serverStarted.Load() {
			t.closeErr = t.server.Close()
		}
		t.releaseStateDir()
	})
	return t.closeErr
}

// drainTaildrop exports received Taildrop files from the taildrop extension's
// staging inbox to the configured drop directory. One goroutine per outbound,
// bound to t.ctx: it exits when the outbound closes. Deletion from the inbox
// only happens after the exported copy is fully written.
func (t *Tailscale) drainTaildrop() {
	name := t.option.Name
	lc, err := t.server.LocalClient()
	if err != nil {
		log.Warnln("[Tailscale](%s) taildrop local client: %v", name, err)
		return
	}
	lastExportErr := map[string]string{}
	for {
		if t.ctx.Err() != nil {
			return
		}
		files, err := lc.AwaitWaitingFiles(t.ctx, time.Hour)
		if err != nil {
			if t.ctx.Err() != nil {
				return
			}
			log.Warnln("[Tailscale](%s) taildrop await: %v", name, err)
			if !waitTaildropRetry(t.ctx) {
				return
			}
			continue
		}
		if t.drainTaildropBatch(lc, files, lastExportErr) && !waitTaildropRetry(t.ctx) {
			return
		}
	}
}

func (t *Tailscale) drainTaildropBatch(lc taildropInbox, files []apitype.WaitingFile, lastExportErr map[string]string) bool {
	name := t.option.Name
	present := make(map[string]struct{}, len(files))
	failed := false
	for _, f := range files {
		present[f.Name] = struct{}{}
		if err := t.exportWaitingFile(lc, f); err != nil {
			failed = true
			log.Warnln("[Tailscale](%s) taildrop export %q (retained in inbox): %v", name, f.Name, err)
			errMsg := err.Error()
			if lastExportErr[f.Name] != errMsg {
				lastExportErr[f.Name] = errMsg
				emitTaildropExportEvent(TaildropExportEvent{
					ProxyName: name,
					FileName:  f.Name,
					Size:      f.Size,
					Err:       err,
				})
			}
		} else {
			delete(lastExportErr, f.Name)
		}
	}
	for fileName := range lastExportErr {
		if _, ok := present[fileName]; !ok {
			delete(lastExportErr, fileName)
		}
	}
	return failed
}

type taildropInbox interface {
	GetWaitingFile(context.Context, string) (io.ReadCloser, int64, error)
	DeleteWaitingFile(context.Context, string) error
}

func waitTaildropRetry(ctx context.Context) bool {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (t *Tailscale) exportWaitingFile(lc taildropInbox, f apitype.WaitingFile) error {
	name := t.option.Name
	if f.Name == "." || filepath.Base(f.Name) != f.Name || !filepath.IsLocal(f.Name) {
		return fmt.Errorf("rejected suspicious name %q", f.Name)
	}
	if err := os.MkdirAll(t.option.DropDir, 0o700); err != nil {
		return fmt.Errorf("create drop directory: %w", err)
	}
	rc, size, err := lc.GetWaitingFile(t.ctx, f.Name)
	if err != nil {
		return fmt.Errorf("get waiting file: %w", err)
	}
	dst, err := os.CreateTemp(t.option.DropDir, ".taildrop-*.partial")
	if err != nil {
		rc.Close()
		return fmt.Errorf("create temporary file: %w", err)
	}
	tmp := dst.Name()
	defer os.Remove(tmp)
	n, copyErr := func() (int64, error) {
		defer rc.Close()
		return io.Copy(dst, rc)
	}()
	syncErr := dst.Sync()
	closeErr := dst.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	if size >= 0 && n != size {
		return fmt.Errorf("size mismatch: got %d want %d", n, size)
	}
	if runtime.GOOS != "android" {
		_ = os.Chmod(tmp, 0o644)
	}
	final, err := nonClobberingPath(t.option.DropDir, f.Name)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return fmt.Errorf("rename file: %w", err)
	}
	if err := lc.DeleteWaitingFile(t.ctx, f.Name); err != nil {
		return fmt.Errorf("delete inbox file after export: %w", err)
	}
	log.Infoln("[Tailscale](%s) taildrop exported: %s (%d bytes)", name, filepath.Base(final), n)
	emitTaildropExportEvent(TaildropExportEvent{
		ProxyName: name,
		FileName:  filepath.Base(final),
		Path:      final,
		Size:      n,
	})
	return nil
}

func nonClobberingPath(dir, name string) (string, error) {
	ext := filepath.Ext(name)
	stem := name[:len(name)-len(ext)]
	for i := 0; ; i++ {
		candidate := filepath.Join(dir, name)
		if i > 0 {
			candidate = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		}
		if _, err := os.Lstat(candidate); os.IsNotExist(err) {
			return candidate, nil
		} else if err != nil {
			return "", err
		}
	}
}
