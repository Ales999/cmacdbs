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

// TestArpMacsByVlan проверяет группировку MAC из `sh arp` по VLAN и канонизацию
// MAC-ключей (разные разделители → один ключ).
func TestArpMacsByVlan(t *testing.T) {
	arp := []string{
		"Internet  172.24.26.65            -   0008.e3ff.fc44  ARPA   Vlan2670",
		"Internet  172.24.26.125         107   7ade.468e.05ad  ARPA   Vlan2670",
		"Internet  172.24.26.68          159   7ADE:468E:05AD  ARPA   Vl2670",
		"Internet  172.16.33.1             -   0008.e3ff.fc30  ARPA   Vlan3830",
		"Internet  10.0.0.1               -   bbcc.ddff.0011  ARPA   Ethernet0/3",
		"Internet  10.0.0.2               -   Incomplete  ARPA   Ethernet0/3",
	}
	got := arpMacsByVlan(arp)

	if len(got[2670]) != 2 || !got[2670]["0008e3fffc44"] || !got[2670]["7ade468e05ad"] {
		t.Errorf("vlan 2670: got %v, want {0008e3fffc44, 7ade468e05ad}", got[2670])
	}
	if len(got[3830]) != 1 || !got[3830]["0008e3fffc30"] {
		t.Errorf("vlan 3830: got %v, want {0008e3fffc30}", got[3830])
	}
	// Incomplete не участвует.
	if _, ok := got[0]; ok {
		t.Errorf("Incomplete MAC должен быть пропущен, получено: %v", got)
	}
}

// TestArpOccupied проверяет эвристику «VLAN занят, если в ARP ≥2 различных MAC».
func TestArpOccupied(t *testing.T) {
	if arpOccupied(map[string]bool{`0008e3fffc44`: true}) {
		t.Errorf("1 MAC (только gateway SVI) должен считаться пустым")
	}
	if !arpOccupied(map[string]bool{`0008e3fffc44`: true, `7ade468e05ad`: true}) {
		t.Errorf("≥2 MAC (gateway + устройство) должны считаться занятыми")
	}
}

// TestSviVlanOccupied проверяет, что SVI считается занятым по MAC-таблице ИЛИ по ARP.
func TestSviVlanOccupied(t *testing.T) {
	arpByVlan := arpMacsByVlan([]string{
		"Internet  172.24.26.65            -   0008.e3ff.fc44  ARPA   Vlan2670",
		"Internet  172.24.26.125         107   7ade.468e.05ad  ARPA   Vlan2670",
	})

	// VLAN 2670: нет dynamic MAC в таблице, но есть устройство по ARP → занят.
	if !sviVlanOccupied(map[int]bool{2670: false}, arpByVlan, 2670) {
		t.Errorf("2670: ARP-устройство должно считать VLAN занятым")
	}
	// VLAN 3830: dynamic MAC в таблице → занят независимо от ARP.
	if !sviVlanOccupied(map[int]bool{3830: true}, map[int]map[string]bool{}, 3830) {
		t.Errorf("3830: dynamic MAC в таблице должен считать VLAN занятым")
	}
	// VLAN 100: нет ни MAC, ни ARP → пустой.
	if sviVlanOccupied(map[int]bool{}, map[int]map[string]bool{}, 100) {
		t.Errorf("100: отсутствие данных должно считать VLAN пустым")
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
