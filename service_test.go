package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/ThingsPanel/thingspanel-connector-tapo-local/internal/fixture"
	sdk "github.com/thingspanel/device-connector-sdk-go"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newFixture(t *testing.T, model string) (*fixture.Device, *httptest.Server) {
	t.Helper()
	d := &fixture.Device{Model: model}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	return d, srv
}
func voucher(u string) map[string]any {
	return map[string]any{"base_url": u, "username": fixture.User, "password": fixture.Password, "third_party_authorized": true, "expected_mac": "AA:BB:CC:DD:EE:FF", "interval_seconds": 30, "timeout_seconds": 3}
}
func config(t *testing.T, u string) pollConfig {
	t.Helper()
	c, e := parseConfig(voucher(u))
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func allowed() []*net.IPNet            { a, _ := parseAllowCIDRs("127.0.0.1/32"); return a }
func client(c pollConfig) *http.Client { return makeHTTPClient(c, allowed()...) }
func TestAuthenticatedModelLayouts(t *testing.T) {
	for _, model := range []string{"P110", "P110M", "P115"} {
		t.Run(model, func(t *testing.T) {
			d, srv := newFixture(t, model)
			c := config(t, srv.URL)
			r, e := poll(context.Background(), c, client(c), time.Now())
			if e != nil || len(r) != 1 || r[0].Err != nil || r[0].ID != fixture.MAC {
				t.Fatal(r, e)
			}
			power := float64(0)
			if model == "P115" {
				power = -32
			}
			for k, w := range map[string]float64{"output": 0, "active_power": power, "today_energy": 1.234, "month_energy": 3.456} {
				v, ok := r[0].Values[k].(float64)
				if !ok || math.Abs(v-w) > 1e-9 {
					t.Fatal(k, v, w)
				}
			}
			if d.Hand1.Load() != 1 || d.Hand2.Load() != 1 || d.Reads.Load() != 2 || d.Writes.Load() != 0 {
				t.Fatal("unexpected wire flow")
			}
		})
	}
}
func TestStrictAuthenticationNoFallback(t *testing.T) {
	d, srv := newFixture(t, "P110")
	c := config(t, srv.URL)
	c.Password = "wrong-synthetic"
	if _, e := poll(context.Background(), c, client(c), time.Now()); e == nil || d.Hand1.Load() != 1 || d.Hand2.Load() != 0 || d.Reads.Load() != 0 {
		t.Fatal("wrong password did not fail closed")
	}
	c = config(t, srv.URL)
	d.Fault.Store(1)
	if _, e := poll(context.Background(), c, client(c), time.Now()); e == nil || d.Hand2.Load() != 0 || d.Reads.Load() != 0 {
		t.Fatal("bad challenge proof accepted")
	}
	d.Fault.Store(2)
	if _, e := poll(context.Background(), c, client(c), time.Now()); e == nil || d.Hand2.Load() != 0 {
		t.Fatal("short challenge accepted")
	}
	d.Fault.Store(3)
	if _, e := poll(context.Background(), c, client(c), time.Now()); e == nil || d.Reads.Load() != 0 {
		t.Fatal("auth rejection ignored")
	}
}
func TestResponseIntegrityAndErrors(t *testing.T) {
	d, srv := newFixture(t, "P110")
	c := config(t, srv.URL)
	for _, n := range []int64{4, 5, 6, 7, 8, 9, 10, 11} {
		d.Fault.Store(n)
		s, e := poll(context.Background(), c, client(c), time.Now())
		if e == nil && (len(s) != 1 || s[0].Err == nil) {
			t.Fatal("bad device response accepted", n, s)
		}
	}
	d.Fault.Store(0)
	s, e := poll(context.Background(), c, client(c), time.Now())
	if e != nil || s[0].Err != nil {
		t.Fatal("recovery", s, e)
	}
	other, otherSrv := newFixture(t, "P100")
	c = config(t, otherSrv.URL)
	if _, e := poll(context.Background(), c, client(c), time.Now()); e == nil || other.Reads.Load() != 1 {
		t.Fatal("non-meter model accepted")
	}
}
func TestScopeAndNoAuthGuess(t *testing.T) {
	for _, u := range []string{"http://user:pass@127.0.0.1", "http://127.0.0.1/path", "http://169.254.169.254", "file:///tmp", "http://127.0.0.1?token=x"} {
		v := voucher(u)
		if _, e := parseConfig(v); e == nil {
			t.Fatal("invalid URL", u)
		}
	}
	for _, k := range []string{"password", "username", "third_party_authorized"} {
		v := voucher("http://127.0.0.1")
		delete(v, k)
		if _, e := parseConfig(v); e == nil {
			t.Fatal("required field", k)
		}
	}
	if _, e := parseAllowCIDRs("0.0.0.0/0"); e == nil {
		t.Fatal("allow-all")
	}
	d, srv := newFixture(t, "P110")
	c := config(t, srv.URL)
	a, _ := parseAllowCIDRs("192.0.2.10/32")
	if _, e := poll(context.Background(), c, makeHTTPClient(c, a...), time.Now()); e == nil || d.Hand1.Load() != 0 {
		t.Fatal("egress leak")
	}
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, srv.URL, 307) }))
	defer redir.Close()
	c = config(t, redir.URL)
	if _, e := poll(context.Background(), c, client(c), time.Now()); e == nil || d.Hand1.Load() != 0 {
		t.Fatal("redirect followed")
	}
}
func TestKnownSessionVectorAndPadding(t *testing.T) {
	local := []byte("0123456789abcdef")
	remote := []byte("fedcba9876543210")
	s := derive(local, remote, authHash("fixture-user", "fixture-pass"))
	seq := int32(42)
	b, e := s.sealAt([]byte(`{"method":"get_device_info"}`), seq)
	if e != nil {
		t.Fatal(e)
	}
	if fmt.Sprintf("%x", b) != "f9a8abf4d06969bb0a5c9cf71e3d795e28c073cdc1699f58cdd97e50f42fa8af5ec04509cd66d1ffde2f3bc9b2119ff0bfedcd747ff795ffcf0eba67125bb243" {
		t.Fatal("vector", fmt.Sprintf("%x", b))
	}
	plain, e := s.openAt(b, seq)
	if e != nil || string(plain) != `{"method":"get_device_info"}` {
		t.Fatal("decode", e)
	}
	if _, e := s.openAt(b, seq+1); e == nil {
		t.Fatal("sequence integrity")
	}
	for _, bad := range [][]byte{{}, make([]byte, 32), make([]byte, 49)} {
		if _, e := s.openAt(bad, seq); e == nil {
			t.Fatal("bad framing")
		}
	}
}
func discovery(t *testing.T, h *handler, u string) sdk.DiscoveredDevice {
	t.Helper()
	res, e := h.ListDevices(context.Background(), sdk.DeviceListRequest{Voucher: marshal(voucher(u)), Page: 1, PageSize: 10})
	if e != nil || res.Total != 1 || len(res.List) != 1 {
		t.Fatal("discovery", res, e)
	}
	d := res.List[0]
	var cfg map[string]any
	_ = json.Unmarshal([]byte(d.ProtocolConfig), &cfg)
	if len(cfg) != 2 || cfg["device_number"] != d.DeviceNumber || cfg["remote_id"] != fixture.MAC {
		t.Fatal("discovery identity", cfg)
	}
	return d
}
func bindingCfg(t *testing.T, d sdk.DiscoveredDevice, u string) map[string]any {
	t.Helper()
	v := voucher(u)
	var cfg map[string]any
	if e := json.Unmarshal([]byte(d.ProtocolConfig), &cfg); e != nil {
		t.Fatal(e)
	}
	for k, x := range cfg {
		v[k] = x
	}
	return v
}
func TestSDKBindingLifecycle(t *testing.T) {
	device, srv := newFixture(t, "P110")
	h := newHandler(sdk.ConnectorInfo{})

	defer h.clearBindings()
	d := discovery(t, h, srv.URL)
	if discovery(t, h, srv.URL).DeviceNumber != d.DeviceNumber || device.Hand1.Load() != 1 {
		t.Fatal("cache identity")
	}
	cfg := bindingCfg(t, d, srv.URL)
	ctx := context.Background()
	if e := h.OnDeviceAdd(ctx, sdk.DeviceAddRequest{DeviceID: "platform-one", AccessToken: "fake", DeviceConfig: cfg}); e != nil {
		t.Fatal(e)
	}
	var statuses []bool
	var tokens []string
	h.publishOverride = func(id, tok string, m map[string]any, online bool) error {
		if id != "platform-one" {
			t.Fatal("platform identity")
		}
		if online && m["active_power"] != float64(0) {
			t.Fatal("missing zero")
		}
		statuses = append(statuses, online)
		tokens = append(tokens, tok)
		return nil
	}
	h.runJob(ctx, h.jobs()[0])
	h.runJob(ctx, h.jobs()[0])
	if len(statuses) != 1 || !statuses[0] {
		t.Fatal(statuses)
	}
	stale := h.jobs()[0]
	if e := h.OnDeviceAdd(ctx, sdk.DeviceAddRequest{DeviceID: "platform-one", AccessToken: "rotated", DeviceConfig: cfg}); e != nil {
		t.Fatal(e)
	}
	h.runJob(ctx, stale)
	if len(tokens) != 1 {
		t.Fatal("stale binding")
	}
	h.runJob(ctx, h.jobs()[0])
	if tokens[1] != "rotated" {
		t.Fatal(tokens)
	}
	state, _ := h.stateFor(config(t, srv.URL))
	state.mu.Lock()
	state.next = time.Time{}
	state.mu.Unlock()
	device.Fault.Store(8)
	h.runJob(ctx, h.jobs()[0])
	if statuses[2] {
		t.Fatal("bad measurement online")
	}
	device.Fault.Store(0)
	state.mu.Lock()
	state.next = time.Time{}
	state.mu.Unlock()
	h.runJob(ctx, h.jobs()[0])
	if !statuses[3] {
		t.Fatal("no recovery")
	}
	_ = h.OnDeviceDelete(ctx, sdk.DeviceDeleteRequest{DeviceID: "platform-one"})
	if len(h.jobs()) != 0 {
		t.Fatal("unbind")
	}
	bad := clone(cfg)
	bad["device_number"] = "svc-assigned"
	if h.OnDeviceAdd(ctx, sdk.DeviceAddRequest{DeviceID: "bad", AccessToken: "fake", DeviceConfig: bad}) == nil {
		t.Fatal("wrong identity accepted")
	}
}
func TestActualSDKHTTPAndMockManagement(t *testing.T) {
	_, upstream := newFixture(t, "P115")
	var access any
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/v1/plugin/service/access/list" || r.Header.Get("Authorization") != "Bearer runtime-only" {
			w.WriteHeader(403)
			return
		}
		a := []any{}
		if access != nil {
			a = append(a, access)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": a})
	}))
	defer backend.Close()
	info := sdk.ConnectorInfo{ServiceIdentifier: "tapo-local", InstanceID: "fake", RuntimeToken: "runtime-only", BackendURL: backend.URL}
	h := newHandler(info)

	defer h.clearBindings()
	server := sdk.NewServer(info, h)
	srv := httptest.NewServer(server)
	defer srv.Close()
	for route, needle := range map[string]string{"/health": "ok", "/api/v1/form/config": "third_party_authorized", "/api/v1/form/config?form_type=CFG": "device_number", "/api/v1/plugin/device/list?voucher=" + url.QueryEscape(marshal(voucher(upstream.URL))) + "&page=1&page_size=10": "device_number"} {
		r, e := http.Get(srv.URL + route)
		if e != nil {
			t.Fatal(e)
		}
		var obj any
		_ = json.NewDecoder(r.Body).Decode(&obj)
		r.Body.Close()
		if r.StatusCode != 200 || !strings.Contains(marshal(obj), needle) {
			t.Fatal("SDK route", route)
		}
	}
	r, e := http.Post(srv.URL+"/api/v1/device/command", "application/json", strings.NewReader(`{"device_id":"id","command":{"set":1}}`))
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode >= 200 && r.StatusCode < 300 {
		t.Fatal("command accepted")
	}
	d := discovery(t, h, upstream.URL)
	access = map[string]any{"voucher": marshal(voucher(upstream.URL)), "devices": []any{map[string]any{"id": "platform-one", "device_number": "svc-namespaced", "protocol_config": d.ProtocolConfig, "voucher": marshal(map[string]any{"username": "token"})}}}
	if e := reconcileOnce(context.Background(), server.Platform(), h); e != nil {
		t.Fatal(e)
	}
	cfg, tok := h.snapshot()
	if cfg["platform-one"]["device_number"] != d.DeviceNumber || tok["platform-one"] != "token" {
		t.Fatal("bad binding identity")
	}
	access = nil
	if e := reconcileOnce(context.Background(), server.Platform(), h); e != nil || len(h.jobs()) != 0 {
		t.Fatal("reconcile unbind", e)
	}
}

func TestCredentialCacheIsolationAndRateLimit(t *testing.T) {
	d, srv := newFixture(t, "P110")
	h := newHandler(sdk.ConnectorInfo{})
	c := config(t, srv.URL)
	s, e := h.stateFor(c)
	if e != nil {
		t.Fatal(e)
	}
	bad := c
	bad.Password = "synthetic-other"
	other, e := h.stateFor(bad)
	if e != nil || other == s {
		t.Fatal("credential cache shared")
	}
	d.Fault.Store(4)
	_, _, e = s.samplesDue(context.Background(), c)
	if e == nil || time.Until(s.next) < 29*time.Second {
		t.Fatal("Retry-After ignored")
	}
	before := d.Hand1.Load()
	_, _, _ = s.samplesDue(context.Background(), c)
	if d.Hand1.Load() != before {
		t.Fatal("cached rate-limit immediately retried")
	}
}
