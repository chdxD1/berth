// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package v1alpha1

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestBypassEmptyListSurvivesJSON(t *testing.T) {
	spec := EgressNATSpec{EgressIPs: []string{"1.1.1.1"}, BypassCIDRs: []string{}}
	b, _ := json.Marshal(spec)
	if !strings.Contains(string(b), `"bypassCIDRs":[]`) {
		t.Fatalf("an explicit empty list must be sent as []: %s", b)
	}
	var back EgressNATSpec
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.BypassCIDRs == nil || len(back.BypassCIDRs) != 0 {
		t.Fatalf("empty list lost: %#v", back.BypassCIDRs)
	}
	if got, _ := back.ParseBypassCIDRs(); len(got) != 0 {
		t.Fatalf("explicit empty list must disable the fallback: %v", got)
	}
	if got := back.DeepCopy(); got.BypassCIDRs == nil {
		t.Fatal("DeepCopy turned [] into nil")
	}
	// absent / null: the CRD default applies (here: the same list from the helper)
	var nilSpec EgressNATSpec
	if got, _ := nilSpec.ParseBypassCIDRs(); len(got) != 6 {
		t.Fatalf("default bypass: %v", got)
	}
	if got, _ := nilSpec.ParseDestinations(); fmt.Sprint(got) != "[0.0.0.0/0 ::/0]" {
		t.Fatalf("default destinations: %v", got)
	}
}

func TestParseDestinations(t *testing.T) {
	s := EgressNATSpec{Destinations: []string{"10.1.2.3/24", "2001:db8:1::5/32"}}
	got, err := s.ParseDestinations()
	if err != nil || fmt.Sprint(got) != "[10.1.2.0/24 2001:db8::/32]" {
		t.Fatalf("host bits are masked off: %v %v", got, err)
	}
	for _, bad := range []string{"10.0.0.0", "10.0.0.0/33", "::ffff:10.0.0.0/104", "fe80::1%eth0/64", "x"} {
		if _, err := (&EgressNATSpec{Destinations: []string{bad}}).ParseDestinations(); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	if _, err := (&EgressNATSpec{Destinations: []string{}}).ParseDestinations(); err == nil {
		t.Error("empty destinations must be rejected")
	}
	fam := PrefixesOfFamily(got, FamilyIPv6)
	if fmt.Sprint(fam) != "[2001:db8::/32]" {
		t.Fatal(fam)
	}
}

func TestValidateAnnounce(t *testing.T) {
	base := func() EgressNATSpec {
		return EgressNATSpec{EgressIPs: []string{"192.0.2.1", "2001:db8::1"}, Announce: &Announce{Mode: AnnounceService, Service: &ServiceAnnounce{}}}
	}
	s := base()
	if err := s.Validate(); err != nil || s.EffectiveAnnounceMode() != AnnounceService || s.ServiceAnnounceOrEmpty().EffectiveExternalTrafficPolicy() != "Local" {
		t.Fatalf("valid Service spec: %v", err)
	}
	for name, mut := range map[string]func(*EgressNATSpec){
		"mode":         func(s *EgressNATSpec) { s.Announce.Mode = "BGP" },
		"etp":          func(s *EgressNATSpec) { s.Announce.Service.ExternalTrafficPolicy = "Nope" },
		"single stack": func(s *EgressNATSpec) { s.Announce.Service.IPFamilyPolicy = "SingleStack" },
		"require dual": func(s *EgressNATSpec) {
			s.EgressIPs = s.EgressIPs[:1]
			s.Announce.Service.IPFamilyPolicy = "RequireDualStack"
		},
	} {
		s := base()
		mut(&s)
		if s.Validate() == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	var empty EgressNATSpec
	if empty.EffectiveAnnounceMode() != AnnounceBuiltin {
		t.Fatal("default mode")
	}
	s = base()
	s.Announce.Service.ExternalTrafficPolicy = "Cluster"
	if w := s.Warnings(); len(w) != 1 || !strings.Contains(w[0], "Cluster") {
		t.Fatalf("warnings %v", w)
	}
}
