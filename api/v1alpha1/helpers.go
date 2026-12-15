// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package v1alpha1

import (
	"fmt"
	"net/netip"
	"sort"
)

// EffectiveRange returns the port range and block size with defaults applied.
func (s *EgressNATSpec) EffectiveRange() (minPort, maxPort, blockSize int) {
	minPort, maxPort, blockSize = int(s.PortRange.Min), int(s.PortRange.Max), int(s.BlockSize)
	if minPort == 0 {
		minPort = int(DefaultPortMin)
	}
	if maxPort == 0 {
		maxPort = int(DefaultPortMax)
	}
	if blockSize == 0 {
		blockSize = int(DefaultBlockSize)
	}
	return
}

// FamilyOf maps an address to its API family.
func FamilyOf(a netip.Addr) Family {
	if a.Unmap().Is4() {
		return FamilyIPv4
	}
	return FamilyIPv6
}

// ParseEgressIPs parses spec.egressIPs and returns the address per family.
// It fails if an address is invalid, a family repeats, or the list is empty.
func (s *EgressNATSpec) ParseEgressIPs() (map[Family]netip.Addr, error) {
	if len(s.EgressIPs) == 0 {
		return nil, fmt.Errorf("at least one egress IP is required")
	}
	out := map[Family]netip.Addr{}
	for _, raw := range s.EgressIPs {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid egress IP %q: %w", raw, err)
		}
		if a.Is4In6() {
			return nil, fmt.Errorf("egress IP %q must not be an IPv4-mapped IPv6 address", raw)
		}
		f := FamilyOf(a)
		if _, dup := out[f]; dup {
			return nil, fmt.Errorf("more than one %s egress IP", f)
		}
		out[f] = a
	}
	return out, nil
}

// ParseExcludedCIDRs parses spec.excludedCIDRs.
func (s *EgressNATSpec) ParseExcludedCIDRs() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(s.ExcludedCIDRs))
	for _, raw := range s.ExcludedCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid excluded CIDR %q: %w", raw, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Default destination and bypass lists; they mirror the CRD defaults so that
// objects that never went through the API server (tests) behave the same.
var (
	DefaultDestinations = []string{"0.0.0.0/0", "::/0"}
	DefaultBypassCIDRs  = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"}
)

// parsePrefixes parses CIDRs. Host bits are masked off (10.1.2.3/24 becomes
// 10.1.2.0/24, as for excludedCIDRs); IPv4-mapped IPv6 prefixes are rejected.
func parsePrefixes(what string, in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, raw := range in {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid %s %q: %w", what, raw, err)
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%s %q must not be an IPv4-mapped IPv6 prefix", what, raw)
		}
		if p.Addr().Zone() != "" {
			return nil, fmt.Errorf("%s %q must not have a zone", what, raw)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// ParseDestinations parses spec.destinations (nil means the default list).
func (s *EgressNATSpec) ParseDestinations() ([]netip.Prefix, error) {
	in := s.Destinations
	if in == nil {
		in = DefaultDestinations
	}
	if len(in) == 0 {
		return nil, fmt.Errorf("destinations must not be empty")
	}
	return parsePrefixes("destination", in)
}

// ParseBypassCIDRs parses spec.bypassCIDRs. nil (field absent) means the
// default list, an explicit empty list means no bypass.
func (s *EgressNATSpec) ParseBypassCIDRs() ([]netip.Prefix, error) {
	in := s.BypassCIDRs
	if in == nil {
		in = DefaultBypassCIDRs
	}
	return parsePrefixes("bypass CIDR", in)
}

// PrefixesOfFamily returns the prefixes of in of family fam, deduplicated and sorted.
func PrefixesOfFamily(in []netip.Prefix, fam Family) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range in {
		if FamilyOf(p.Addr()) != fam || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

// Warnings returns non-fatal problems of a valid spec: destinations of a
// family without an egress IP are ignored, and an egress none of whose
// destinations is usable never NATs anything.
func (s *EgressNATSpec) Warnings() []string {
	ips, err := s.ParseEgressIPs()
	if err != nil {
		return nil
	}
	var w []string
	dst, err := s.ParseDestinations()
	if err != nil {
		return nil
	}
	usable := 0
	for _, fam := range []Family{FamilyIPv4, FamilyIPv6} {
		n := len(PrefixesOfFamily(dst, fam))
		if _, ok := ips[fam]; ok {
			usable += n
		} else if n > 0 {
			w = append(w, fmt.Sprintf("%d %s destination(s) ignored: no %s egress IP", n, fam, fam))
		}
	}
	if usable == 0 {
		w = append(w, "no destination matches the family of an egress IP: this egress never NATs")
	}
	if s.EffectiveAnnounceMode() == AnnounceService && s.ServiceAnnounceOrEmpty().EffectiveExternalTrafficPolicy() == "Cluster" {
		w = append(w, "announce.service.externalTrafficPolicy Cluster: the load-balancer implementation may attract return traffic to nodes outside gatewayNodeSelector, which do not steer it")
	}
	return w
}

// EffectiveOnUnavailable returns spec.onUnavailable with the CRD default
// (Drop) applied, so objects that never went through the API server behave
// the same.
func (s *EgressNATSpec) EffectiveOnUnavailable() OnUnavailable {
	if s.OnUnavailable == "" {
		return OnUnavailableDrop
	}
	return s.OnUnavailable
}

// Validate performs the semantic validation that CRD schema rules cannot (or
// duplicate for clients that bypass them). It returns the first problem found.
func (s *EgressNATSpec) Validate() error {
	switch s.EffectiveOnUnavailable() {
	case OnUnavailableDrop, OnUnavailableHold, OnUnavailableAllow:
	default:
		return fmt.Errorf("invalid onUnavailable %q (want Drop, Hold or Allow)", s.OnUnavailable)
	}
	if _, err := s.ParseEgressIPs(); err != nil {
		return err
	}
	if err := validateAnnounce(s); err != nil {
		return err
	}
	if _, err := s.ParseExcludedCIDRs(); err != nil {
		return err
	}
	if _, err := s.ParseDestinations(); err != nil {
		return err
	}
	if _, err := s.ParseBypassCIDRs(); err != nil {
		return err
	}
	minP, maxP, bs := s.EffectiveRange()
	if minP < 1 || maxP > 65535 || minP > maxP {
		return fmt.Errorf("invalid portRange [%d,%d]", minP, maxP)
	}
	if bs < 64 || bs > 4096 || bs&(bs-1) != 0 {
		return fmt.Errorf("blockSize %d must be a power of two in [64,4096]", bs)
	}
	return nil
}

// EffectiveAnnounceMode returns spec.announce.mode with the default (Builtin).
func (s *EgressNATSpec) EffectiveAnnounceMode() AnnounceMode {
	if s.Announce == nil || s.Announce.Mode == "" {
		return AnnounceBuiltin
	}
	return s.Announce.Mode
}

// ServiceAnnounceOrEmpty returns spec.announce.service (never nil).
func (s *EgressNATSpec) ServiceAnnounceOrEmpty() ServiceAnnounce {
	if s.Announce == nil || s.Announce.Service == nil {
		return ServiceAnnounce{}
	}
	return *s.Announce.Service
}

// EffectiveExternalTrafficPolicy returns the Service's externalTrafficPolicy
// with the default (Local).
func (s ServiceAnnounce) EffectiveExternalTrafficPolicy() string {
	if s.ExternalTrafficPolicy == "" {
		return "Local"
	}
	return s.ExternalTrafficPolicy
}

// AssignedEgressIPs returns, per family, whether the egress IP is listed in
// status.loadBalancer.ingressIPs (announce mode Service).
func (e *EgressNAT) AssignedEgressIPs() map[Family]bool {
	out := map[Family]bool{}
	ips, err := e.Spec.ParseEgressIPs()
	if err != nil || e.Status.LoadBalancer == nil {
		return out
	}
	for _, raw := range e.Status.LoadBalancer.IngressIPs {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if want, ok := ips[FamilyOf(a)]; ok && want == a {
			out[FamilyOf(a)] = true
		}
	}
	return out
}

func validateAnnounce(s *EgressNATSpec) error {
	switch s.EffectiveAnnounceMode() {
	case AnnounceBuiltin, AnnounceService:
	default:
		return fmt.Errorf("invalid announce.mode %q (want Builtin or Service)", s.Announce.Mode)
	}
	sa := s.ServiceAnnounceOrEmpty()
	switch sa.EffectiveExternalTrafficPolicy() {
	case "Local", "Cluster":
	default:
		return fmt.Errorf("invalid announce.service.externalTrafficPolicy %q (want Local or Cluster)", sa.ExternalTrafficPolicy)
	}
	ips, _ := s.ParseEgressIPs()
	switch sa.IPFamilyPolicy {
	case "", "PreferDualStack", "RequireDualStack":
	case "SingleStack":
		if len(ips) > 1 {
			return fmt.Errorf("announce.service.ipFamilyPolicy SingleStack cannot carry two egress IPs")
		}
	default:
		return fmt.Errorf("invalid announce.service.ipFamilyPolicy %q", sa.IPFamilyPolicy)
	}
	if sa.IPFamilyPolicy == "RequireDualStack" && len(ips) < 2 {
		return fmt.Errorf("announce.service.ipFamilyPolicy RequireDualStack needs two egress IPs")
	}
	return nil
}
