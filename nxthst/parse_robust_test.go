package nxthst

import (
	"fmt"
	"testing"
)

// TestParseprtchLargeBundle проверяет, что Port-Channel с числом членов больше
// старой границы среза (14) парсится целиком, без потери портов — см. REVIEW.md п.8.
func TestParseprtchLargeBundle(t *testing.T) {
	const n = 20
	lines := []string{"Group: 99"}
	for i := 1; i <= n; i++ {
		lines = append(lines, fmt.Sprintf("Port: TenGigabitEthernet1/0/%d", i))
	}
	// Следующая группа — опора, на которой парсер должен остановиться.
	lines = append(lines, "Group: 100", "Port: TenGigabitEthernet1/0/99")

	got := parseprtch(lines)
	if len(got) != 2 {
		t.Fatalf("expected 2 groups, got %d: %v", len(got), got)
	}
	if got[0].GroupID != "Po99" {
		t.Errorf("group id = %q, want Po99", got[0].GroupID)
	}
	if len(got[0].GroupPorts) != n {
		t.Errorf("expected %d ports in Po99, got %d: %v", n, len(got[0].GroupPorts), got[0].GroupPorts)
	}
}

// TestParsecdpRealWorld проверяет парсинг реального вывода `sh cdp entry * | i
// Device|Interface` с 9500: домен в Device ID отрезается, серийник nexus в
// скобках вырезается (reNexus), длинные имена интерфейсов нормализуются
// (TwentyFiveGigE* → «Twe…», GigabitEthernet* → «Gi…», Ethernet* → «Et…» —
// style nexus в Port ID).
func TestParsecdpRealWorld(t *testing.T) {
	lines := []string{
		"Device ID: jbl3650.dom.com",
		"Interface: GigabitEthernet0/0,  Port ID (outgoing port): GigabitEthernet2/0/48",
		"Device ID: nexus5548_1(XXXXXX12345)",
		"Interface: TwentyFiveGigE1/0/16,  Port ID (outgoing port): Ethernet1/26",
	}
	got := parsecdp(lines)
	want := []CdpLineData{
		{Remname: "jbl3650", Locface: "Gi0/0", Remface: "Gi2/0/48"},
		{Remname: "nexus5548_1", Locface: "Twe1/0/16", Remface: "Et1/26"},
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d entries, got %d: %v", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestParseRobustNoPanic проверяет, что «битые» строки вывода коммутатора не
// роняют парсер паникой (index out of range) — см. REVIEW.md п.2.
func TestParseRobustNoPanic(t *testing.T) {
	// Device ID короче 3 полей + Interface без полного набора полей.
	if got := parsecdp([]string{"Device ID:", "Interface: X, Port ID (outgoing port): Y"}); got != nil {
		t.Errorf("parsecdp short id = %v, want nil", got)
	}
	// Interface-строка с недостаточным числом полей.
	if got := parsecdp([]string{"Device ID: h", "Interface: X"}); got != nil {
		t.Errorf("parsecdp short iface = %v, want nil", got)
	}
	// parseCdpLine напрямую: короткий id.
	if d := parseCdpLine("Device ID:", "Interface: a, Port ID (outgoing port): b"); d != (CdpLineData{}) {
		t.Errorf("parseCdpLine short id = %v, want zero", d)
	}
	// parseCdpLine напрямую: короткая ifaces-line (<7 полей).
	if d := parseCdpLine("Device ID: h", "Interface: a"); d != (CdpLineData{}) {
		t.Errorf("parseCdpLine short iface = %v, want zero", d)
	}

	// Group без номера и Port без порта.
	if got := parseprtch([]string{"Group:", "Port:"}); got != nil {
		t.Errorf("parseprtch malformed = %v, want nil", got)
	}

	// Device ID в последней строке (иначе txtlines[n:n+2] ушёл бы за пределы).
	if got := parsecdp([]string{"Device ID: last"}); got != nil {
		t.Errorf("parsecdp trailing Device ID = %v, want nil", got)
	}

	// FindNextPortbyMac на пустом/битом вводе не должен паниковать.
	FindNextPortbyMac(nil, NewLocMacLineData("", "", "Gi0/1"))
	FindNextPortbyMac([]string{"garbage"}, NewLocMacLineData("", "", "Po99"))
}
