package sniffer

import (
	"bytes"
	"net/netip"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules/common"
)

func TestGuardTunTLS(t *testing.T) {
	const protected = "protected.example"
	const group = "residential-fixture"
	rule := R.NewDomainSuffix(protected, group)
	for _, tc := range []struct {
		name     string
		inbound  C.Type
		network  C.NetWork
		port     uint16
		sni      string
		expected string
	}{
		{"TUN protected HTTPS", C.TUN, C.TCP, 443, "API.Protected.Example", "api.protected.example"},
		{"earlier ordinary domain override", C.TUN, C.TCP, 443, "ordinary.protected.example", ""},
		{"ordinary HTTPS", C.TUN, C.TCP, 443, "ordinary.example", ""},
		{"suffix boundary", C.TUN, C.TCP, 443, "notprotected.example", ""},
		{"HTTP port", C.TUN, C.TCP, 80, protected, ""},
		{"explicit proxy", C.SOCKS5, C.TCP, 443, protected, ""},
		{"QUIC", C.TUN, C.UDP, 443, protected, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{}
			config.SetTunTLSRules(group, []C.Rule{R.NewDomain("ordinary.protected.example", "relay"), rule, R.NewDomain("ordinary.example", "relay")})
			dispatcher, err := NewDispatcher(config)
			if err != nil {
				t.Fatal(err)
			}
			ip := netip.MustParseAddr("192.0.2.7")
			m := &C.Metadata{Type: tc.inbound, NetWork: tc.network, DstIP: ip, DstPort: tc.port}
			wire := makeTestTLSRecords(makeTestClientHello(tc.sni, 0))
			conn := N.NewBufferedConn(&chunkedConn{t: t, chunks: [][]byte{wire}})
			dispatcher.SniffTunTLS(conn, m)
			if dispatcher.Enable() || m.SniffHost != tc.expected || m.Host != "" || m.DstIP != ip {
				t.Fatalf("unexpected routing or dial target: %s %s %v", m.SniffHost, m.Host, m.DstIP)
			}
			if tc.expected != "" {
				if got, e := conn.Peek(len(wire)); e != nil || !bytes.Equal(got, wire) {
					t.Fatal("ClientHello was consumed")
				}
			} else if (tc.inbound != C.TUN || tc.port != 443 || tc.network != C.TCP) && conn.Peeked() {
				t.Fatal("unrelated traffic was inspected")
			}
		})
	}
	config := &Config{SkipDomain: []C.DomainMatcher{domainMatcherFunc(func(s string) bool { return s == protected })}}
	config.SetTunTLSRules(group, []C.Rule{rule})
	d, err := NewDispatcher(config)
	if err != nil {
		t.Fatal(err)
	}
	m := &C.Metadata{Type: C.TUN, NetWork: C.TCP, DstIP: netip.MustParseAddr("192.0.2.8"), DstPort: 443}
	d.SniffTunTLS(N.NewBufferedConn(&chunkedConn{t: t, chunks: [][]byte{makeTestTLSRecords(makeTestClientHello(protected, 0))}}), m)
	if m.SniffHost != "" {
		t.Fatal("skip-domain was ignored")
	}
	m.Host = "from-dns.example"
	d.SniffTunTLS(nil, m)
	m.Host = ""
	m.SniffHost = "subscription.example"
	d.SniffTunTLS(nil, m)
}
