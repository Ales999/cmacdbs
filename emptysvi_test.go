package main

import (
	"testing"
	"time"
)

// TestSviVlanLabel проверяет приведение интерфейса SVI к виду vlan<N>.
func TestSviVlanLabel(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"Vl587", "vlan587"},
		{"Vl591", "vlan591"},
		{"Vlan592", "vlan592"},
		{" vl594 ", "vlan594"},
		{"Vl1000", "vlan1000"},
		{"TenGigabitEthernet1/1", "tengigabitethernet1/1"},
	}
	for _, c := range cases {
		if got := sviVlanLabel(c.in); got != c.want {
			t.Errorf("sviVlanLabel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestShowEmptySVIsBySwitch проверяет, что -l выводит только vlan<N> по
// указанному комутатору (регистронезависимо), без лишних сообщений.
func TestShowEmptySVIsBySwitch(t *testing.T) {
	newTestDB(t)

	now := time.Now()
	stats := CollectStats{
		ScanTime: now,
		EmptySVIs: []sviSummaryEntry{
			{SwitchID: "spb9500x", Interface: "Vl587"},
			{SwitchID: "spb9500x", Interface: "Vl591"},
			{SwitchID: "spb9500x", Interface: "Vl592"},
			{SwitchID: "spb9500x", Interface: "Vl594"},
			{SwitchID: "moscow01", Interface: "Vl10"},
		},
	}
	if err := saveCollectStats(stats); err != nil {
		t.Fatalf("saveCollectStats: %v", err)
	}

	const want = "vlan587\nvlan591\nvlan592\nvlan594\n"

	if got := captureStdout(t, func() { showEmptySVIsBySwitch("spb9500x") }); got != want {
		t.Errorf("spb9500x: output = %q, want %q", got, want)
	}
	if got := captureStdout(t, func() { showEmptySVIsBySwitch("  SPB9500X  ") }); got != want {
		t.Errorf("case/trim: output = %q, want %q", got, want)
	}
	if got := captureStdout(t, func() { showEmptySVIsBySwitch("moscow01") }); got != "vlan10\n" {
		t.Errorf("moscow01: output = %q, want %q", got, "vlan10\n")
	}
	if got := captureStdout(t, func() { showEmptySVIsBySwitch("noswitch") }); got != "" {
		t.Errorf("noswitch: output = %q, want empty", got)
	}
}
