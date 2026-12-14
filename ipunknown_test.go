package main

import (
	"testing"
)

func TestIpOrUnknown(t *testing.T) {
	if got := ipOrUnknown(""); got != ipUnknown {
		t.Errorf("ipOrUnknown(\"\") = %q, want %q", got, ipUnknown)
	}
	if got := ipOrUnknown("192.168.128.94"); got != "192.168.128.94" {
		t.Errorf("ipOrUnknown(ip) = %q, want the ip itself", got)
	}
}

func TestMergeUnfoundRecordKeepsRealIP(t *testing.T) {
	cur := UnfoundRecord{MacAddress: "64315023887d", IP: "192.168.128.94"}
	rec := UnfoundRecord{MacAddress: "64315023887d", Reason: "external", IP: ipUnknown}
	got := mergeUnfoundRecord(cur, rec)
	if got.IP != "192.168.128.94" {
		t.Errorf("merge must keep real IP, got %q", got.IP)
	}
}

func TestMergeUnfoundRecordAcceptsNewIP(t *testing.T) {
	cur := UnfoundRecord{MacAddress: "64315023887d", IP: ipUnknown}
	rec := UnfoundRecord{MacAddress: "64315023887d", Reason: "external", IP: "192.168.128.94"}
	got := mergeUnfoundRecord(cur, rec)
	if got.IP != "192.168.128.94" {
		t.Errorf("merge must accept new IP, got %q", got.IP)
	}
}

func TestBuildArpIpIndexVlan128Line(t *testing.T) {
	arp := []string{
		"Internet  192.168.128.94         22   6431.5023.887d  ARPA   Vlan128",
	}
	idx := buildArpIpIndex(arp)
	ip := resolveArpIP(idx, "64315023887d")
	if ip != "192.168.128.94" {
		t.Errorf("resolveArpIP = %q, want 192.168.128.94", ip)
	}
	if _, ok := idx["6431.5023.887d"]; !ok {
		t.Errorf("index key missing: %v", idx)
	}
	macAddr := macToKey("6431.5023.887d")
	if macAddr != "64315023887d" {
		t.Errorf("macToKey = %q, want 64315023887d", macAddr)
	}
}
