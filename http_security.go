// Derived from P001, Apache-2.0, modified for Tapo.
package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

func blockedAddress(ip net.IP) bool {
	return ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}
func parseAllowCIDRs(raw string) ([]*net.IPNet, error) {
	var networks []*net.IPNet
	for _, v := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		_, n, err := net.ParseCIDR(v)
		if err != nil {
			return nil, errors.New("TAPO_ALLOWED_CIDRS contains invalid CIDR")
		}
		bits, _ := n.Mask.Size()
		if bits == 0 {
			return nil, errors.New("TAPO_ALLOWED_CIDRS may not include universal /0")
		}
		networks = append(networks, n)
	}
	return networks, nil
}
func destinationAllowed(ip net.IP, networks []*net.IPNet) bool {
	if blockedAddress(ip) {
		return false
	}
	if len(networks) == 0 {
		return false
	}
	for _, n := range networks {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
func makeHTTPClient(c pollConfig, networks ...*net.IPNet) *http.Client {
	dialer := &net.Dialer{Timeout: time.Duration(c.TimeoutSeconds) * time.Second}
	return &http.Client{
		Timeout: time.Duration(c.TimeoutSeconds) * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, errors.New("invalid endpoint address")
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil {
					return nil, errors.New("endpoint DNS failed")
				}
				for _, ip := range ips {
					if !destinationAllowed(ip.IP, networks) {
						return nil, errors.New("forbidden destination address")
					}
				}
				for _, ip := range ips {
					conn, e := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
					if e == nil {
						return conn, nil
					}
				}
				return nil, errors.New("endpoint connection failed")
			},
			MaxIdleConns: 4, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
}
