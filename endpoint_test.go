package main

import (
	"reflect"
	"testing"
)

func trunkCDPData() SwitchMACData {
	return SwitchMACData{
		SwitchName: "root-sw",
		CDPNeighbors: map[string]CDPNeighbor{
			"GigabitEthernet1/0/49": {
				NeighborHostname: "vnukovo9410",
				NeighborDeviceID: "vnukovo9410",
				LocalInterface:   "GigabitEthernet1/0/49",
				RemoteInterface:  "TenGigabitEthernet1/3/0/3",
			},
		},
	}
}

func TestSelectMacEndpointTrunkPortIsLink(t *testing.T) {
	allCollected := []SwitchMACData{trunkCDPData()}
	linkIfaceBySwitch := buildLinkIfaceBySwitch(allCollected)

	locations := []macLocation{
		{switchName: "root-sw", iface: "Gi1/0/49"},
		{switchName: "vnukovo9410", iface: "Gi2/1/0/15"},
	}
	endpoint, linkLocs := selectMacEndpoint(locations, linkIfaceBySwitch)
	if endpoint == nil {
		t.Fatal("endpoint is nil, want access port on vnukovo9410")
	}
	if endpoint.switchName != "vnukovo9410" || endpoint.iface != "Gi2/1/0/15" {
		t.Errorf("endpoint = %s/%s, want vnukovo9410/Gi2/1/0/15", endpoint.switchName, endpoint.iface)
	}
	if len(linkLocs) != 1 || linkLocs[0].switchName != "root-sw" || linkLocs[0].iface != "Gi1/0/49" {
		t.Errorf("linkLocs = %+v, want [root-sw/Gi1/0/49]", linkLocs)
	}
}

func TestSelectMacEndpointAccessPortFirst(t *testing.T) {
	locations := []macLocation{
		{switchName: "swA", iface: "Gi1/0/1"},
		{switchName: "swA", iface: "Gi1/0/2"},
	}
	endpoint, linkLocs := selectMacEndpoint(locations, nil)
	if endpoint == nil || endpoint.iface != "Gi1/0/1" {
		t.Fatalf("endpoint = %+v, want swA/Gi1/0/1", endpoint)
	}
	if len(linkLocs) != 0 {
		t.Errorf("linkLocs = %+v, want empty", linkLocs)
	}
}

func TestSelectMacEndpointAllLink(t *testing.T) {
	locations := []macLocation{
		{switchName: "swA", iface: "Po14"},
		{switchName: "swA", iface: "Port-channel15"},
	}
	endpoint, linkLocs := selectMacEndpoint(locations, nil)
	if endpoint != nil {
		t.Errorf("endpoint = %+v, want nil", endpoint)
	}
	if len(linkLocs) != 2 {
		t.Errorf("linkLocs = %+v, want both", linkLocs)
	}
}

func TestIsLinkPortLocationCDPOnly(t *testing.T) {
	data := trunkCDPData()
	linkIfaceBySwitch := buildLinkIfaceBySwitch([]SwitchMACData{data})
	if !isLinkPortLocation("root-sw", "Gi1/0/49", linkIfaceBySwitch) {
		t.Error("trunk port known via CDP must be link")
	}
	if isLinkPortLocation("root-sw", "Gi1/0/50", linkIfaceBySwitch) {
		t.Error("access port not in CDP must not be link")
	}
	if !isLinkPortLocation("root-sw", "Po14", linkIfaceBySwitch) {
		t.Error("Po14 must be link by name")
	}
}

func TestEtherChannelIfaceNames(t *testing.T) {
	lines := []string{
		"Group: 14",
		"Port: Te1/0/14",
		"Port: Te1/0/15",
		"Group: 16",
		"Port: Te1/0/16",
		"Device ID: sw1.domain",
		"Interface: Gi1/0/1,  Port ID (outgoing port): TenGigabitEthernet1/0/2",
	}
	got := etherChannelIfaceNames(lines)
	want := []string{"Po14", "Te1/0/14", "Te1/0/15", "Po16", "Te1/0/16"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("etherChannelIfaceNames = %v, want %v", got, want)
	}
}
