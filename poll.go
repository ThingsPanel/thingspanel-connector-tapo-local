package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type pollConfig struct {
	Endpoint, Username, Password, ExpectedMAC string
	ThirdPartyAuthorized                      bool
	IntervalSeconds, TimeoutSeconds           int
}
type sample struct {
	ID, Name string
	Values   map[string]any
	Observed time.Time
	Err      error
}
type pollError struct {
	reason     string
	retryAfter time.Duration
}

func (e *pollError) Error() string { return e.reason }

var macPattern = regexp.MustCompile("^[0-9a-f]{12}$")
var modelPattern = regexp.MustCompile(`^(P110|P110M|P115)(?:\([A-Z0-9-]{2,8}\))?$`)

func normalizeMAC(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", "-", "").Replace(s))
}
func validMAC(s string) bool {
	return macPattern.MatchString(s) && s != "000000000000" && s != "ffffffffffff"
}
func seconds(v map[string]any, k string, d, min, max int) (int, error) {
	raw, ok := v[k]
	if !ok || raw == nil {
		return d, nil
	}
	var n int
	switch x := raw.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < float64(min) || x > float64(max) {
			return 0, errors.New("invalid interval")
		}
		n = int(x)
	case int:
		n = x
	case string:
		i, e := strconv.Atoi(x)
		if e != nil {
			return 0, errors.New("invalid interval")
		}
		n = i
	default:
		return 0, errors.New("invalid interval")
	}
	if n < min || n > max {
		return 0, errors.New("interval outside bounds")
	}
	return n, nil
}
func parseConfig(v map[string]any) (pollConfig, error) {
	c := pollConfig{ExpectedMAC: normalizeMAC(value(v, "expected_mac"))}
	c.Username, _ = v["username"].(string)
	c.Password, _ = v["password"].(string)
	c.ThirdPartyAuthorized, _ = v["third_party_authorized"].(bool)
	if !c.ThirdPartyAuthorized {
		return c, errors.New("authorized native third-party integration must be confirmed")
	}
	if c.Username == "" || c.Password == "" || len(c.Username) > 320 || len(c.Password) > 1024 || strings.TrimSpace(c.Username) != c.Username || strings.ContainsAny(c.Username+c.Password, "\r\n") {
		return c, errors.New("authorized username and password required")
	}
	endpoint := value(v, "base_url")
	u, e := url.Parse(endpoint)
	if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.Opaque != "" || len(endpoint) > 512 || strings.ContainsAny(endpoint, "\r\n\t ") {
		return c, errors.New("base_url must be HTTP(S) device origin only")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && blockedAddress(ip) {
		return c, errors.New("invalid host")
	}
	if p := u.Port(); p != "" {
		n, er := strconv.Atoi(p)
		if er != nil || n < 1 || n > 65535 {
			return c, errors.New("invalid port")
		}
	}
	c.Endpoint = u.Scheme + "://" + strings.ToLower(u.Host)
	if c.ExpectedMAC != "" && !validMAC(c.ExpectedMAC) {
		return c, errors.New("invalid expected MAC")
	}
	if c.IntervalSeconds, e = seconds(v, "interval_seconds", 60, 30, 86400); e != nil {
		return c, e
	}
	if c.TimeoutSeconds, e = seconds(v, "timeout_seconds", 10, 1, 30); e != nil {
		return c, e
	}
	return c, nil
}
func groupKey(c pollConfig) string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func deviceNumber(_ pollConfig, id string) string {
	h := sha256.Sum256([]byte("tapo-local\x00" + id))
	return "tapo-" + hex.EncodeToString(h[:12])
}
func number(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, e := n.Float64()
		return f, e == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	default:
		return 0, false
	}
}
func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func stringv(v any) string       { s, _ := v.(string); return s }
func setReading(out *sample, m map[string]any, key, source string, scale float64, required, nonnegative bool) {
	v, exists := m[source]
	if !exists && !required {
		return
	}
	n, ok := number(v)
	if !ok || (nonnegative && n < 0) {
		out.Err = errors.New("invalid meter reading")
		return
	}
	out.Values[key] = n * scale
}
func poll(ctx context.Context, c pollConfig, client *http.Client, now time.Time) ([]sample, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.TimeoutSeconds)*time.Second)
	defer cancel()
	// No retry with alternate credentials, weaker protocol or unauthenticated port.
	session, e := newSession(ctx, c, client, now)
	if e != nil {
		return nil, e
	}
	info, e := session.read(ctx, "get_device_info", now)
	if e != nil {
		return nil, e
	}
	model := stringv(info["model"])
	if !modelPattern.MatchString(model) {
		return nil, errors.New("unsupported P-series energy monitor")
	}
	mac := normalizeMAC(stringv(info["mac"]))
	if !validMAC(mac) || (c.ExpectedMAC != "" && mac != c.ExpectedMAC) {
		return nil, errors.New("Tapo device MAC mismatch")
	}
	if typ, exists := info["type"]; exists && (!strings.HasPrefix(stringv(typ), "SMART.TAPOPLUG")) {
		return nil, errors.New("device type mismatch")
	}
	on, ok := info["device_on"].(bool)
	if !ok {
		return nil, errors.New("invalid relay state")
	}
	met, e := session.read(ctx, "get_energy_usage", now)
	if e != nil {
		return nil, e
	}
	out := sample{ID: mac, Name: fmt.Sprintf("Tapo %s", model), Values: map[string]any{"output": float64(0)}, Observed: now.UTC()}
	if on {
		out.Values["output"] = float64(1)
	}
	// Device reports current_power in mW, today/month energy in Wh. Never fabricate a lifetime counter from repeated daily values.
	setReading(&out, met, "active_power", "current_power", .001, true, false)
	setReading(&out, met, "today_energy", "today_energy", .001, true, true)
	setReading(&out, met, "month_energy", "month_energy", .001, true, true)
	if out.Err != nil {
		out.Values = nil
	}
	return []sample{out}, nil
}
