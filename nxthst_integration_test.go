package main

import (
	"testing"

	"github.com/ales999/cmacdbs/nxthst"
)

// TestFindNextPortbyMacIntegration проверяет, что nxthst резолвит линк-порт
// (и обычный, и Port-Channel) до соседнего хоста, отрезая домен. Опора на
// реальный вывод `sh cdp entry * | i Device|Interface` +
// `sh etherchannel detail | i Group:|Port:`.
func TestFindNextPortbyMacIntegration(t *testing.T) {
	// Switch swA: Po14 -> myswcm36, Po15 -> myswcm37 (Port-Channel, члены —
	// длинные имена), прямой порт -> server1 (с доменом).
	filtered := []string{
		"Group: 14",
		"Port: FiftyGigE2/0/39",
		"Port: FiftyGigE2/0/40",
		"Group: 15",
		"Port: TenGigabitEthernet1/1/4",
		"Port: TenGigabitEthernet1/1/5",
		"Device ID: myswcm36",
		"Interface: FiftyGigE2/0/39,  Port ID (outgoing port): TenGigabitEthernet1/0/2",
		"Device ID: myswcm36",
		"Interface: FiftyGigE2/0/40,  Port ID (outgoing port): TenGigabitEthernet1/0/3",
		"Device ID: myswcm37",
		"Interface: TenGigabitEthernet1/1/4,  Port ID (outgoing port): TenGigabitEthernet2/1/4",
		"Device ID: myswcm37",
		"Interface: TenGigabitEthernet1/1/5,  Port ID (outgoing port): TenGigabitEthernet2/1/5",
		"Device ID: server1.mydomain.internal",
		"Interface: TenGigabitEthernet1/1/9,  Port ID (outgoing port): Ethernet1/33",
		// Po16: разные CDP-соседи на членах (аналог vPC) — одна сущность, не аомалия.
		"Group: 16",
		"Port: TenGigabitEthernet1/1/6",
		"Device ID: hostA",
		"Interface: TenGigabitEthernet1/1/6,  Port ID (outgoing port): Ethernet1/1",
		"Device ID: hostB",
		"Interface: TenGigabitEthernet1/1/6,  Port ID (outgoing port): Ethernet1/2",
		// 9500: etherchannel detail даёт краткие «Twe…», cdp entry — длинное
		// «TwentyFiveGigE…» и серийник nexus в Device ID.
		"Group: 1",
		"Port: Twe1/0/1",
		"Port: Twe2/0/1",
		"Device ID: nexus5548_1(XXXXXX12345)",
		"Interface: TwentyFiveGigE1/0/1,  Port ID (outgoing port): Ethernet1/26",
	}

	cases := []struct {
		iface       string
		wantFound   bool
		wantHost    string
		wantAnomaly bool
	}{
		{"Po14", true, "myswcm36", false},
		{"Port-channel14", true, "myswcm36", false},
		{"Po15", true, "myswcm37", false},
		{"TenGigabitEthernet1/1/9", true, "server1", false},
		{"TenGigabitEthernet1/1/4", true, "myswcm37", false},
		// Po16 — разные соседи на портах одной группы (аналог vPC): одна сущность,
		// поэтому найденный линк, не аомалия; representative-хост — первый по
		// появлению (hostA → hosta).
		{"Po16", true, "hosta", false},
		// 9500: Port-Channel с краткими «Twe…»-членами резолвится в nexus-хост
		// (серийник в Device ID отрезан, TwentyFiveGigE нормализован в «Twe»).
		{"Po1", true, "nexus5548_1", false},
	}
	for _, c := range cases {
		found, host, anomaly, _ := nxthst.FindNextPortbyMac(filtered, nxthst.NewLocMacLineData("", "", c.iface))
		if found != c.wantFound || host != c.wantHost || anomaly != c.wantAnomaly {
			t.Errorf("iface %q: got found=%v host=%q anomaly=%v, want found=%v host=%q anomaly=%v",
				c.iface, found, host, anomaly, c.wantFound, c.wantHost, c.wantAnomaly)
		}
	}
}
