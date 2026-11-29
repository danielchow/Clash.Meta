//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/tailscale/client/tailscale/apitype"
)

type testTaildropInbox struct {
	data      string
	size      int64
	deleted   bool
	deleteErr error
}

func (f *testTaildropInbox) GetWaitingFile(context.Context, string) (io.ReadCloser, int64, error) {
	return io.NopCloser(strings.NewReader(f.data)), f.size, nil
}

func (f *testTaildropInbox) DeleteWaitingFile(context.Context, string) error {
	f.deleted = f.deleteErr == nil
	return f.deleteErr
}

func TestTaildropStartsOnlyWhenReceiverStarted(t *testing.T) {
	oldHome := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	t.Cleanup(func() { C.SetHomeDir(oldHome) })
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "offline test control", http.StatusServiceUnavailable)
	}))
	defer control.Close()
	receiver, err := NewTailscale(TailscaleOption{
		Name: "taildrop-start-test", StateDir: "state", DropDir: "downloads", ControlURL: control.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()

	// NewTailscale alone must not eagerly start tsnet.Server during config parse.
	if receiver.serverStarted.Load() {
		t.Fatal("NewTailscale eagerly started tsnet.Server before StartReceiver")
	}

	receiver.StartReceiver()
	select {
	case <-receiver.backendInitCh:
		if receiver.backendInitErr != nil {
			t.Fatal(receiver.backendInitErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("receiver did not initialize after StartReceiver")
	}
}

func TestTailscaleSingleOwnerStateDirHandoffAndCancel(t *testing.T) {
	oldHome := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	t.Cleanup(func() { C.SetHomeDir(oldHome) })
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "offline test control", http.StatusServiceUnavailable)
	}))
	defer control.Close()

	makeNode := func(name string) *Tailscale {
		t.Helper()
		node, err := NewTailscale(TailscaleOption{
			Name: name, StateDir: "shared-state", DropDir: "downloads", ControlURL: control.URL,
		})
		if err != nil {
			t.Fatal(err)
		}
		return node
	}

	t1 := makeNode("ts-1")
	defer t1.Close()
	t1.StartReceiver()
	select {
	case <-t1.backendInitCh:
		if t1.backendInitErr != nil {
			t.Fatal(t1.backendInitErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("t1 failed to initialize")
	}

	// Starting t2 on the same StateDir must cleanly close t1 before starting t2.
	t2 := makeNode("ts-2")
	defer t2.Close()
	t2.StartReceiver()
	select {
	case <-t1.doneCh:
	case <-time.After(10 * time.Second):
		t.Fatal("t1 was not closed when t2 claimed StateDir")
	}
	select {
	case <-t2.backendInitCh:
		if t2.backendInitErr != nil {
			t.Fatal(t2.backendInitErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("t2 failed to initialize after t1 closed")
	}

	// Rapid t2 -> t3 -> t4 handoff with immediate t3 close must never deadlock.
	t3 := makeNode("ts-3")
	t4 := makeNode("ts-4")
	defer t4.Close()
	t3.StartReceiver()
	_ = t3.Close()
	t4.StartReceiver()
	select {
	case <-t4.backendInitCh:
		if t4.backendInitErr != nil {
			t.Fatal(t4.backendInitErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("t4 failed to initialize during rapid handoff")
	}
	if err := t4.Close(); err != nil {
		t.Fatal(err)
	}
	tailscaleStateOwnersMu.Lock()
	_, stillOwned := tailscaleStateOwners[t4.stateKey]
	tailscaleStateOwnersMu.Unlock()
	if stillOwned {
		t.Fatal("stateDir owner leaked after Close")
	}
}

func TestTailscaleStartFailureReleasesStateDirOwner(t *testing.T) {
	home := t.TempDir()
	oldHome := C.Path.HomeDir()
	C.SetHomeDir(home)
	t.Cleanup(func() { C.SetHomeDir(oldHome) })

	// Put a regular file at stateDir so tsnet.Server.Start fails with ENOTDIR/EEXIST.
	badState := filepath.Join(home, "blocked-state")
	if err := os.WriteFile(badState, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	node, err := NewTailscale(TailscaleOption{Name: "ts-fail", StateDir: "blocked-state"})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	if err := node.start(); err == nil {
		t.Fatal("expected tsnet.Server.Start to fail when state-dir is a file")
	}
	tailscaleStateOwnersMu.Lock()
	_, stillOwned := tailscaleStateOwners[node.stateKey]
	tailscaleStateOwnersMu.Unlock()
	if stillOwned {
		t.Fatal("stateDir owner leaked after start failure")
	}
}

func TestTailscaleExcludedInterfaces(t *testing.T) {
	for _, excluded := range []string{"tun0", "tun1", "FlClash"} {
		if !isExcludedTailscaleInterface(excluded) {
			t.Errorf("expected %q to be excluded", excluded)
		}
	}
	for _, allowed := range []string{"wlan0", "rmnet_data0", "ccmni0", "eth0", "en0"} {
		if isExcludedTailscaleInterface(allowed) {
			t.Errorf("expected %q to be allowed", allowed)
		}
	}
}

func TestUnderlyingAdapterUnwrapsAutoCloseAndSingMux(t *testing.T) {
	inner := NewRejectWithOption(RejectOption{Name: "inner"})
	wrapped := NewAutoCloseProxyAdapter(inner)
	defer wrapped.Close()

	type underlying interface {
		UnderlyingAdapter() C.ProxyAdapter
	}
	u, ok := wrapped.(underlying)
	if !ok {
		t.Fatal("autoCloseProxyAdapter does not implement UnderlyingAdapter() C.ProxyAdapter")
	}
	if u.UnderlyingAdapter() != inner {
		t.Fatalf("UnderlyingAdapter() = %v, want %v", u.UnderlyingAdapter(), inner)
	}

	muxed := &SingMux{ProxyAdapter: inner}
	if muxed.UnderlyingAdapter() != inner {
		t.Fatalf("SingMux.UnderlyingAdapter() = %v, want %v", muxed.UnderlyingAdapter(), inner)
	}
}

func TestTaildropExport(t *testing.T) {
	for _, name := range []string{"hello.txt", "empty.txt", "你好.txt"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "downloads")
			data := "Taildrop payload"
			if name == "empty.txt" {
				data = ""
			}
			inbox := &testTaildropInbox{data: data, size: int64(len(data))}
			receiver := &Tailscale{ctx: context.Background(), option: TailscaleOption{DropDir: dir}}
			for i := 0; i < 2; i++ {
				inbox.deleted = false
				if err := receiver.exportWaitingFile(inbox, apitype.WaitingFile{Name: name}); err != nil {
					t.Fatal(err)
				}
				if !inbox.deleted {
					t.Fatal("inbox not acknowledged")
				}
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 2 {
				t.Fatalf("got %d files, want 2 without overwriting", len(entries))
			}
			for _, entry := range entries {
				got, err := os.ReadFile(filepath.Join(dir, entry.Name()))
				if err != nil || string(got) != data {
					t.Fatalf("contents %q, err %v", got, err)
				}
			}
		})
	}
}

func TestTaildropRetryAfterStorageFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "downloads")
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	inbox := &testTaildropInbox{data: "abc", size: 3}
	receiver := &Tailscale{ctx: context.Background(), option: TailscaleOption{DropDir: dir}}
	file := apitype.WaitingFile{Name: "test.txt"}
	if err := receiver.exportWaitingFile(inbox, file); err == nil {
		t.Fatal("expected storage failure")
	}
	if inbox.deleted {
		t.Fatal("lost inbox on failed export")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := receiver.exportWaitingFile(inbox, file); err != nil {
		t.Fatal(err)
	}
	if !inbox.deleted {
		t.Fatal("retry did not acknowledge inbox")
	}
}

func TestTaildropRejectsInvalidTransfers(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int64
	}{
		{"../escape", 3}, {"/absolute", 3}, {".", 3}, {"truncated.txt", 4}, {"empty.txt", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			inbox := &testTaildropInbox{data: "abc", size: tc.size}
			receiver := &Tailscale{ctx: context.Background(), option: TailscaleOption{DropDir: dir}}
			if err := receiver.exportWaitingFile(inbox, apitype.WaitingFile{Name: tc.name}); err == nil {
				t.Fatal("expected failure")
			}
			if inbox.deleted {
				t.Fatal("deleted failed transfer")
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 0 {
				t.Fatalf("left temporary files: %v", entries)
			}
		})
	}
}

func TestTaildropDeleteFailure(t *testing.T) {
	dir := t.TempDir()
	inbox := &testTaildropInbox{data: "abc", size: 3, deleteErr: errors.New("unavailable")}
	receiver := &Tailscale{ctx: context.Background(), option: TailscaleOption{DropDir: dir}}
	if err := receiver.exportWaitingFile(inbox, apitype.WaitingFile{Name: "test.txt"}); err == nil {
		t.Fatal("expected acknowledgement failure")
	}
	got, err := os.ReadFile(filepath.Join(dir, "test.txt"))
	if err != nil || string(got) != "abc" {
		t.Fatalf("export lost: %q, %v", got, err)
	}
}

func TestTaildropRetryCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitTaildropRetry(ctx) {
		t.Fatal("retry continued after close")
	}
}

func TestTaildropNonClobberingPathErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "test.txt")); err != nil {
		t.Fatal(err)
	}
	got, err := nonClobberingPath(dir, "test.txt")
	if err != nil || filepath.Base(got) != "test (1).txt" {
		t.Fatalf("got %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := nonClobberingPath(filepath.Join(dir, "file"), "test.txt"); err == nil {
		t.Fatal("expected ENOTDIR")
	}
}

func TestBuildTailscaleMaskedPrefsClearsExitNodeWhenEmpty(t *testing.T) {
	mp, err := buildTailscaleMaskedPrefs(TailscaleOption{Name: "ts", ExitNode: ""})
	if err != nil {
		t.Fatalf("buildTailscaleMaskedPrefs returned err: %v", err)
	}
	if mp == nil {
		t.Fatal("expected non-nil MaskedPrefs to clear persisted exit-node state")
	}
	if !mp.ExitNodeIPSet || !mp.ExitNodeIDSet || !mp.AutoExitNodeSet {
		t.Fatalf("expected all exit node clear flags set, got ip=%v id=%v auto=%v",
			mp.ExitNodeIPSet, mp.ExitNodeIDSet, mp.AutoExitNodeSet)
	}
	if mp.ExitNodeIP.IsValid() || mp.ExitNodeID != "" || mp.AutoExitNode != "" {
		t.Fatalf("expected zero exit node values, got ip=%v id=%q auto=%q",
			mp.ExitNodeIP, mp.ExitNodeID, mp.AutoExitNode)
	}

	autoMP, err := buildTailscaleMaskedPrefs(TailscaleOption{Name: "ts", ExitNode: "auto:any"})
	if err != nil {
		t.Fatalf("buildTailscaleMaskedPrefs auto returned err: %v", err)
	}
	if autoMP == nil || !autoMP.AutoExitNodeSet || autoMP.AutoExitNode == "" {
		t.Fatalf("expected auto exit node set, got %+v", autoMP)
	}
}

func TestTailscaleStartErrorRecordedOnFailure(t *testing.T) {
	home := t.TempDir()
	oldHome := C.Path.HomeDir()
	C.SetHomeDir(home)
	t.Cleanup(func() { C.SetHomeDir(oldHome) })

	badState := filepath.Join(home, "blocked-state")
	if err := os.WriteFile(badState, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	node, err := NewTailscale(TailscaleOption{Name: "ts-err", StateDir: "blocked-state"})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	if node.StartError() != nil {
		t.Fatalf("StartError before start = %v, want nil", node.StartError())
	}
	if err := node.start(); err == nil {
		t.Fatal("expected start failure")
	}
	if node.StartError() == nil {
		t.Fatal("expected StartError to record failure after start error")
	}
}

func TestTaildropExportNotifyEmitsAfterDeleteAndDeduplicatesRetryErrors(t *testing.T) {
	var events []TaildropExportEvent
	SetTaildropExportNotify(func(ev TaildropExportEvent) {
		events = append(events, ev)
	})
	t.Cleanup(func() { SetTaildropExportNotify(nil) })

	dir := t.TempDir()
	receiver := &Tailscale{
		ctx:    context.Background(),
		option: TailscaleOption{Name: "ts-notify", DropDir: dir},
	}

	failInbox := &testTaildropInbox{data: "abc", size: 3, deleteErr: errors.New("ack failed")}
	if err := receiver.exportWaitingFile(failInbox, apitype.WaitingFile{Name: "f1.txt"}); err == nil {
		t.Fatal("expected delete failure")
	}
	if len(events) != 0 {
		t.Fatalf("got %d events before inbox ack succeeded, want 0", len(events))
	}

	okInbox := &testTaildropInbox{data: "abc", size: 3}
	if err := receiver.exportWaitingFile(okInbox, apitype.WaitingFile{Name: "f2.txt"}); err != nil {
		t.Fatalf("exportWaitingFile = %v", err)
	}
	if len(events) != 1 || events[0].Err != nil || events[0].FileName != "f2.txt" || events[0].Size != 3 {
		t.Fatalf("unexpected success event: %+v", events)
	}

	events = nil
	badDir := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(badDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	failReceiver := &Tailscale{
		ctx:    context.Background(),
		option: TailscaleOption{Name: "ts-dedup", DropDir: badDir},
	}
	blockedInbox := &testTaildropInbox{data: "abc", size: 3}
	lastErr := map[string]string{}
	waiting := []apitype.WaitingFile{{Name: "blocked.txt", Size: 3}}

	if !failReceiver.drainTaildropBatch(blockedInbox, waiting, lastErr) {
		t.Fatal("expected first drainTaildropBatch to report failure")
	}
	if !failReceiver.drainTaildropBatch(blockedInbox, waiting, lastErr) {
		t.Fatal("expected second drainTaildropBatch to report failure")
	}
	if len(events) != 1 || events[0].Err == nil || events[0].FileName != "blocked.txt" {
		t.Fatalf("duplicate retry error emitted %d events (%+v), want 1", len(events), events)
	}

	if err := os.Remove(badDir); err != nil {
		t.Fatal(err)
	}
	if failReceiver.drainTaildropBatch(blockedInbox, waiting, lastErr) {
		t.Fatal("expected drainTaildropBatch to succeed after storage recovery")
	}
	if len(lastErr) != 0 {
		t.Fatalf("expected lastExportErr cleared after recovery, got %+v", lastErr)
	}
	if len(events) != 2 || events[1].Err != nil || events[1].FileName != "blocked.txt" {
		t.Fatalf("expected success event after recovery, got %+v", events)
	}
}
