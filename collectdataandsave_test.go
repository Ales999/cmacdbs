package main

import (
	"errors"
	"reflect"
	"testing"

	"github.com/ales999/cisaccs/v2"
)

func TestSplitCisCmdResults(t *testing.T) {
	results := []cisaccs.CisCmdResult{
		{Cmd: "sh mac address-table", Lines: []string{"mac1", "mac2"}},
		{Cmd: "sh int description | b ^Vl", Lines: []string{"Vl10", "desc"}},
		{Cmd: "sh etherchannel detail | i Group:|Port:", Lines: []string{"Group: 1", "Port: Gi1/0/1"}},
		{Cmd: "sh cdp entry * | i Device|Interface", Lines: []string{"Device ID: sw01", "Interface: Gi1/1"}},
		{Cmd: "sh arp", Lines: []string{"internet 10.0.0.1", "1234.abcd.ef01"}},
	}

	output1, output2, cdpOut, arpOut := splitCisCmdResults(results)

	if !reflect.DeepEqual(output1, []string{"mac1", "mac2"}) {
		t.Errorf("output1 = %v, want [mac1 mac2]", output1)
	}
	if !reflect.DeepEqual(output2, []string{"Vl10", "desc"}) {
		t.Errorf("output2 = %v, want [Vl10 desc]", output2)
	}
	wantCdp := []string{"Group: 1", "Port: Gi1/0/1", "Device ID: sw01", "Interface: Gi1/1"}
	if !reflect.DeepEqual(cdpOut, wantCdp) {
		t.Errorf("cdpOut = %v, want %v", cdpOut, wantCdp)
	}
	wantArp := []string{"internet 10.0.0.1", "1234.abcd.ef01"}
	if !reflect.DeepEqual(arpOut, wantArp) {
		t.Errorf("arpOut = %v, want %v", arpOut, wantArp)
	}
}

func TestSplitCisCmdResultsWithCommandErr(t *testing.T) {
	results := []cisaccs.CisCmdResult{
		{Cmd: "sh mac address-table", Lines: []string{"mac1"}},
		{Cmd: "sh int description | b ^Vl", Err: errors.New("timeout")},
		{Cmd: "sh etherchannel detail | i Group:|Port:", Lines: []string{"Group: 1"}},
		{Cmd: "sh cdp entry * | i Device|Interface", Lines: []string{"Device ID: sw01"}},
		{Cmd: "sh arp", Err: errors.New("timeout")},
	}

	output1, output2, cdpOut, arpOut := splitCisCmdResults(results)

	if !reflect.DeepEqual(output1, []string{"mac1"}) {
		t.Errorf("output1 = %v, want [mac1]", output1)
	}
	if len(output2) != 0 {
		t.Errorf("output2 = %v, want empty", output2)
	}
	wantCdp := []string{"Group: 1", "Device ID: sw01"}
	if !reflect.DeepEqual(cdpOut, wantCdp) {
		t.Errorf("cdpOut = %v, want %v", cdpOut, wantCdp)
	}
	if len(arpOut) != 0 {
		t.Errorf("arpOut = %v, want empty", arpOut)
	}
}

func TestSplitCisCmdResultsWrongLen(t *testing.T) {
	results := []cisaccs.CisCmdResult{
		{Cmd: "sh mac address-table", Lines: []string{"mac1"}},
	}
	output1, output2, cdpOut, arpOut := splitCisCmdResults(results)
	if output1 != nil || output2 != nil || cdpOut != nil || arpOut != nil {
		t.Errorf("expected all nil on wrong result length, got %v %v %v %v", output1, output2, cdpOut, arpOut)
	}
}