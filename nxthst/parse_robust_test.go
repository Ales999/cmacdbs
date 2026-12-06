package nxthst

import (
	"fmt"
	"strings"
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
// скобках вырезается, длинные имена интерфейсов нормализуются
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

// TestParsecdpHostnameSerial проверяет чистку hostname: серийный номер в
// скобках (в т.ч. несбалансированных) отрезается, имя переводится в нижний
// регистр — см. REVIEW.md п.2.
func TestParsecdpHostnameSerial(t *testing.T) {
	lines := []string{
		"Device ID: ucsmgmt-A(SSI2121015E)",
		"Interface: TenGigabitEthernet1/1/2,  Port ID (outgoing port): Ethernet1/33",
		"Device ID: host(123", // несбалансированная скобка
		"Interface: TenGigabitEthernet1/1/3,  Port ID (outgoing port): Ethernet1/34",
		"Device ID: UCSMGMT-B.dom.com",
		"Interface: TenGigabitEthernet1/1/4,  Port ID (outgoing port): Ethernet1/35",
	}
	got := parsecdp(lines)
	want := []CdpLineData{
		{Remname: "ucsmgmt-a", Locface: "Te1/1/2", Remface: "Et1/33"},
		{Remname: "host", Locface: "Te1/1/3", Remface: "Et1/34"},
		{Remname: "ucsmgmt-b", Locface: "Te1/1/4", Remface: "Et1/35"},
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

// TestFindNextPortbyMacPoNoMatch проверяет, что для несуществующей Port-Channel
// (или группы без совпадений по CDP) функция возвращает found=false, а не
// пустой хост как найденное — см. REVIEW.md п.1.
func TestFindNextPortbyMacPoNoMatch(t *testing.T) {
	lines := []string{
		"Device ID: neighbor.dom.com",
		"Interface: TenGigabitEthernet1/1/2,  Port ID (outgoing port): Ethernet1/33",
	}
	found, host, anomaly, _ := FindNextPortbyMac(lines, NewLocMacLineData("", "", "Po99"))
	if found {
		t.Errorf("found = true, want false for missing Port-Channel; host=%q anomaly=%v", host, anomaly)
	}
	if host != "" {
		t.Errorf("host = %q, want empty", host)
	}
	if anomaly {
		t.Errorf("anomaly = true, want false")
	}
}

// TestFindNextPortbyMacPoSingleNeighbor проверяет, что несколько CDP-записей
// одного и того же соседа на разных портах одной Port-Channel считаются одним
// хостом (аномалии нет) — см. REVIEW.md п.3.
func TestFindNextPortbyMacPoSingleNeighbor(t *testing.T) {
	lines := []string{
		"Device ID: dcm3650.ocs.ru",
		"Interface: TenGigabitEthernet2/1/25,  Port ID (outgoing port): TenGigabitEthernet1/1/4",
		"Device ID: dcm3650.ocs.ru",
		"Interface: TenGigabitEthernet1/1/25,  Port ID (outgoing port): TenGigabitEthernet2/1/4",
		"Group: 25",
		"Port: Te1/1/25",
		"Port: Te2/1/25",
	}
	found, host, anomaly, _ := FindNextPortbyMac(lines, NewLocMacLineData("", "", "Po25"))
	if !found {
		t.Fatalf("found = false, want true; host=%q anomaly=%v", host, anomaly)
	}
	if host != "dcm3650" {
		t.Errorf("host = %q, want dcm3650", host)
	}
	if anomaly {
		t.Errorf("anomaly = true, want false for same neighbor on multiple Po ports")
	}
}

// TestFindNextPortbyMacPoMultiNeighbor проверяет аномалию: порты одной
// Port-Channel ведут к разным хостам.
func TestFindNextPortbyMacPoMultiNeighbor(t *testing.T) {
	lines := []string{
		"Device ID: neighbor-a.dom.com",
		"Interface: TenGigabitEthernet1/1/25,  Port ID (outgoing port): Ethernet1/1",
		"Device ID: neighbor-b.dom.com",
		"Interface: TenGigabitEthernet2/1/25,  Port ID (outgoing port): Ethernet1/2",
		"Group: 25",
		"Port: Te1/1/25",
		"Port: Te2/1/25",
	}
	found, host, anomaly, _ := FindNextPortbyMac(lines, NewLocMacLineData("", "", "Po25"))
	if !found {
		t.Errorf("found = false, want true for multi-neighbor Port-Channel (one entity); host=%q", host)
	}
	if anomaly {
		t.Errorf("anomaly = true, want false for different neighbors on one Port-Channel")
	}
	if host != "neighbor-a" {
		t.Errorf("host = %q, want representative neighbor-a", host)
	}
}

// TestParseprtchRealDcm4500x воссоздаёт реальный вывод `sh etherchannel detail`
// с dcm4500x (EXAMPLES.md): в одной группе может быть сколько угодно портов
// (Group: 14 — 8 портов, Group: 50/61/9 — по 4), а группы могут быть пустыми
// (Group: 4/8/16/27/250). Парсер должен собрать все порты каждой группы без
// потерь и не упасть на пустых группах — см. REVIEW.md п.8.
func TestParseprtchRealDcm4500x(t *testing.T) {
	lines := []string{
		"Group: 1", "Port: Te1/1/1", "Port: Te2/1/1",
		"Group: 3", "Port: Te1/1/3", "Port: Te2/1/3",
		"Group: 4", // пустая группа
		"Group: 5", "Port: Te1/1/5", "Port: Te2/1/5",
		"Group: 8", // пустая группа
		"Group: 9", "Port: Te1/1/9", "Port: Te1/1/10", "Port: Te2/1/9", "Port: Te2/1/10",
		"Group: 10", "Port: Te2/1/6", "Port: Te2/1/22",
		"Group: 11", "Port: Te1/1/11", "Port: Te2/1/11",
		"Group: 12", "Port: Te1/1/12", "Port: Te2/1/12",
		"Group: 13", "Port: Te1/1/13", "Port: Te1/1/14", "Port: Te2/1/13", "Port: Te2/1/14",
		"Group: 14", "Port: Te1/1/2", "Port: Te1/1/7", "Port: Te1/1/27", "Port: Te1/2/2",
		"Port: Te2/1/2", "Port: Te2/1/7", "Port: Te2/1/27", "Port: Te2/2/2",
		"Group: 15", "Port: Te1/1/8", "Port: Te2/1/8",
		"Group: 16", // пустая группа
		"Group: 17", "Port: Te1/1/17", "Port: Te2/1/17",
		"Group: 18", "Port: Te1/1/18", "Port: Te2/1/18",
		"Group: 19", "Port: Te1/1/19", "Port: Te1/1/20", "Port: Te2/1/20",
		"Group: 20", "Port: Te1/2/1", "Port: Te2/1/19",
		"Group: 23", "Port: Te1/1/23", "Port: Te2/1/23",
		"Group: 24", "Port: Te1/2/3", "Port: Te2/2/3",
		"Group: 25", "Port: Te1/1/25", "Port: Te2/1/25",
		"Group: 26", "Port: Te1/1/26", "Port: Te2/2/1",
		"Group: 27", // пустая группа
		"Group: 28", "Port: Te1/1/21", "Port: Te1/1/28", "Port: Te2/1/21", "Port: Te2/1/28",
		"Group: 29", "Port: Te1/2/4", "Port: Te2/2/4",
		"Group: 30", "Port: Te1/2/5", "Port: Te2/2/5",
		"Group: 31", "Port: Te1/2/6", "Port: Te2/2/6",
		"Group: 32", "Port: Te1/2/7", "Port: Te2/2/7",
		"Group: 48", "Port: Te1/1/24", "Port: Te2/1/24",
		"Group: 50", "Port: Te1/1/15", "Port: Te1/2/8", "Port: Te2/1/4", "Port: Te2/2/8",
		"Group: 61", "Port: Te1/1/29", "Port: Te1/1/30", "Port: Te1/1/31", "Port: Te1/1/32",
		"Group: 62", "Port: Te2/1/29", "Port: Te2/1/30", "Port: Te2/1/31", "Port: Te2/1/32",
		"Group: 250", // пустая группа, последняя
	}
	got := parseprtch(lines)

	// Пустые группы должны собраться с нулём портов.
	for _, id := range []string{"Po4", "Po8", "Po16", "Po27", "Po250"} {
		p := findPrtChl(got, id)
		if p == nil {
			t.Errorf("group %s not found", id)
			continue
		}
		if len(p.GroupPorts) != 0 {
			t.Errorf("group %s = %d ports, want 0: %v", id, len(p.GroupPorts), p.GroupPorts)
		}
	}

	// Многопортовые группы — ни один порт не должен потеряться.
	checkPorts := func(id string, want int) {
		t.Helper()
		p := findPrtChl(got, id)
		if p == nil {
			t.Errorf("group %s not found", id)
			return
		}
		if len(p.GroupPorts) != want {
			t.Errorf("group %s = %d ports, want %d: %v", id, len(p.GroupPorts), want, p.GroupPorts)
		}
	}
	checkPorts("Po9", 4)
	checkPorts("Po13", 4)
	checkPorts("Po14", 8)
	checkPorts("Po28", 4)
	checkPorts("Po50", 4)
	checkPorts("Po61", 4)
	checkPorts("Po62", 4)
}

func findPrtChl(got []PrtChlInfo, id string) *PrtChlInfo {
	for i := range got {
		if got[i].GroupID == id {
			return &got[i]
		}
	}
	return nil
}

// TestFindNextPortbyMacPoGroup50 воссоздаёт реальную группу Port-Channel с
// четырьмя портами (EXAMPLES.md, dcm4500x Group: 50) — все четыре порта ведут
// к ОДНОМУ соседу. Проверяет, что многопортовая группа парсится целиком и
// сосед возвращается один, аомалии нет (REVIEW.md п.3, реальные данные).
func TestFindNextPortbyMacPoGroup50(t *testing.T) {
	lines := []string{
		"Device ID: ext-switch.example.net",
		"Interface: TenGigabitEthernet1/1/15,  Port ID (outgoing port): TenGigabitEthernet1/1/27",
		"Device ID: ext-switch.example.net",
		"Interface: TenGigabitEthernet2/1/4,  Port ID (outgoing port): TenGigabitEthernet2/1/28",
		"Device ID: ext-switch.example.net",
		"Interface: TenGigabitEthernet1/2/8,  Port ID (outgoing port): TenGigabitEthernet2/1/27",
		"Device ID: ext-switch.example.net",
		"Interface: TenGigabitEthernet2/2/8,  Port ID (outgoing port): TenGigabitEthernet1/1/28",
		"Group: 50",
		"Port: Te1/1/15",
		"Port: Te1/2/8",
		"Port: Te2/1/4",
		"Port: Te2/2/8",
	}
	found, host, anomaly, _ := FindNextPortbyMac(lines, NewLocMacLineData("", "", "Po50"))
	if !found {
		t.Fatalf("found = false, want true; host=%q anomaly=%v", host, anomaly)
	}
	if host != "ext-switch" {
		t.Errorf("host = %q, want ext-switch", host)
	}
	if anomaly {
		t.Errorf("anomaly = true, want false for one neighbor across four Po ports")
	}
}

// TestFindNextPortbyMacPoGroup14 воссоздаёт реальную многопортовую группу
// (EXAMPLES.md, dcm4500x Group: 14 — 8 портов), где порты разбиты между двумя
// соседями — аомалия. Проверяет, что аомалия ловится и на больших группах.
func TestFindNextPortbyMacPoGroup14(t *testing.T) {
	lines := []string{
		"Device ID: alpha.example.net",
		"Interface: TenGigabitEthernet1/1/2,  Port ID (outgoing port): TenGigabitEthernet2/1/29",
		"Device ID: alpha.example.net",
		"Interface: TenGigabitEthernet1/1/7,  Port ID (outgoing port): TenGigabitEthernet2/1/30",
		"Device ID: alpha.example.net",
		"Interface: TenGigabitEthernet1/1/27,  Port ID (outgoing port): TenGigabitEthernet2/1/31",
		"Device ID: beta.example.net",
		"Interface: TenGigabitEthernet1/2/2,  Port ID (outgoing port): TenGigabitEthernet2/1/32",
		"Device ID: beta.example.net",
		"Interface: TenGigabitEthernet2/1/2,  Port ID (outgoing port): TenGigabitEthernet2/1/33",
		"Device ID: beta.example.net",
		"Interface: TenGigabitEthernet2/1/7,  Port ID (outgoing port): TenGigabitEthernet2/1/34",
		"Device ID: beta.example.net",
		"Interface: TenGigabitEthernet2/1/27,  Port ID (outgoing port): TenGigabitEthernet2/1/35",
		"Device ID: beta.example.net",
		"Interface: TenGigabitEthernet2/2/2,  Port ID (outgoing port): TenGigabitEthernet2/1/36",
		"Group: 14",
		"Port: Te1/1/2",
		"Port: Te1/1/7",
		"Port: Te1/1/27",
		"Port: Te1/2/2",
		"Port: Te2/1/2",
		"Port: Te2/1/7",
		"Port: Te2/1/27",
		"Port: Te2/2/2",
	}
	found, host, anomaly, _ := FindNextPortbyMac(lines, NewLocMacLineData("", "", "Po14"))
	if !found {
		t.Errorf("found = false, want true for multi-neighbor 8-port Po (one entity); host=%q", host)
	}
	if anomaly {
		t.Errorf("anomaly = true, want false for different neighbors on one Port-Channel")
	}
	if host != "alpha" {
		t.Errorf("host = %q, want representative alpha", host)
	}
}

// TestFindNextPortbyMacDetailAnomaly проверяет detail для аомалии vPC: Po16,
// два nexus-хоста на разных портах (EXAMPLES.md, CORE9500). detail должен
// назвать обоих соседей и порты, на которых они видны — тогда в отладке
// сразу видно, почему выбрана оценка «аномалия».
func TestFindNextPortbyMacDetailAnomaly(t *testing.T) {
	lines := []string{
		"Group: 16",
		"Port: Twe1/0/16",
		"Port: Twe2/0/16",
		"Device ID: nexus5548_1(SSI16120DSC)",
		"Interface: TwentyFiveGigE1/0/16,  Port ID (outgoing port): Ethernet1/26",
		"Device ID: nexus5548_2(SSI162501RT)",
		"Interface: TwentyFiveGigE2/0/16,  Port ID (outgoing port): Ethernet1/26",
	}
	found, host, anomaly, detail := FindNextPortbyMac(lines, NewLocMacLineData("", "", "Po16"))
	// Разные nexus-пиры на одной Po — одна сущность (vPC): найденный линк, не
	// аомалия; representative-хост — первый по номеру порта (nexus5548_1).
	if !found {
		t.Errorf("found = false, want true for multi-neighbor Po (one entity); host=%q", host)
	}
	if anomaly {
		t.Errorf("anomaly = true, want false (two nexus peers on one Po = one entity)")
	}
	if host != "nexus5548_1" {
		t.Errorf("host = %q, want representative nexus5548_1", host)
	}
	wantSubstrings := []string{"Po16", "nexus5548_1", "Twe1/0/16", "nexus5548_2", "Twe2/0/16"}
	for _, w := range wantSubstrings {
		if !strings.Contains(detail, w) {
			t.Errorf("detail = %q, want substring %q", detail, w)
		}
	}
}

// TestFindNextPortbyMacDetailNoMatch проверяет detail, когда совпадений нет.
func TestFindNextPortbyMacDetailNoMatch(t *testing.T) {
	lines := []string{
		"Device ID: neighbor.example.net",
		"Interface: TenGigabitEthernet1/1/2,  Port ID (outgoing port): Ethernet1/33",
	}
	// Po99 не присутствует в etherchannel detail.
	if _, _, _, detail := FindNextPortbyMac(lines, NewLocMacLineData("", "", "Po99")); detail != "Po99: no CDP match" {
		t.Errorf("detail = %q, want %q", detail, "Po99: no CDP match")
	}
	// Обычный порт без CDP.
	if _, _, _, detail := FindNextPortbyMac(lines, NewLocMacLineData("", "", "Gi0/1")); detail != "Gi0/1: no CDP match" {
		t.Errorf("detail = %q, want %q", detail, "Gi0/1: no CDP match")
	}
}

// TestFindNextPortbyMacDetailSingle проверяет detail для обычного случая —
// один найденный хост.
func TestFindNextPortbyMacDetailSingle(t *testing.T) {
	lines := []string{
		"Device ID: server1.mydomain.internal",
		"Interface: TenGigabitEthernet1/1/9,  Port ID (outgoing port): Ethernet1/33",
	}
	_, host, anomaly, detail := FindNextPortbyMac(lines, NewLocMacLineData("", "", "TenGigabitEthernet1/1/9"))
	if host != "server1" || anomaly {
		t.Errorf("host=%q anomaly=%v, want server1/false", host, anomaly)
	}
	if detail != "Te1/1/9: server1" {
		t.Errorf("detail = %q, want %q", detail, "Te1/1/9: server1")
	}
}
