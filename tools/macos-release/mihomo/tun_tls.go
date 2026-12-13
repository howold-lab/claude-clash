package sniffer

import (
	"strings"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

func isTunDomainRule(kind C.RuleType) bool {
	switch kind {
	case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard:
		return true
	}
	return false
}

// Keep earlier domain overrides in order, without running DNS or process lookups a second time.
func (c *Config) SetTunTLSRules(target string, rules []C.Rule) {
	c.tunTarget, c.tunRules = target, nil
	if target == "" {
		return
	}
	for i := len(rules) - 1; i >= 0; i-- {
		if rules[i].Adapter() == target && isTunDomainRule(rules[i].RuleType()) {
			c.tunRules = rules[:i+1]
			return
		}
	}
}

// The subscription's sniffers run first. A recovered name is for rule matching only.
func (sd *Dispatcher) SniffTunTLS(conn *N.BufferedConn, m *C.Metadata) {
	if sd == nil || len(sd.tunTLS) == 0 || m.Type != C.TUN || m.NetWork != C.TCP ||
		m.DstPort != 443 || !m.DstIP.IsValid() || m.Host != "" || m.SniffHost != "" || !sd.acceptsAddress(m) {
		return
	}
	host, _, err := readTCPDomain(sd.tunTLS, conn, m)
	if err != nil {
		return
	}
	host = strings.ToLower(host)
	if !sd.domainCanReplace(host) {
		return
	}
	probe := C.Metadata{SniffHost: host}
	for _, rule := range sd.tunRules {
		if !isTunDomainRule(rule.RuleType()) && rule.RuleType() != C.MATCH {
			continue
		}
		if wrapper, ok := rule.(C.RuleWrapper); ok {
			if wrapper.IsDisabled() {
				continue
			}
			rule = wrapper.Unwrap()
		}
		if matched, _ := rule.Match(&probe, C.RuleMatchHelper{}); matched {
			if rule.Adapter() == sd.tunTarget && isTunDomainRule(rule.RuleType()) {
				m.SniffHost = host
			}
			return
		}
	}
}
