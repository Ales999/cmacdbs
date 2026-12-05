package nxthst

import "testing"

// TestConvertLongIfaceName фиксирует нормализацию имён интерфейсов на реальных
// формах вывода коммутаторов (9500/4500): длинная форма из `sh cdp entry *` /
// `sh arp` / `sh mac address-table` и краткая Cisco-аббревиатура из
// `sh etherchannel detail` должны сводиться к одному каноническому виду
// (первые 2 символа + номер порта; исключение — TwentyFiveGigE* → «Twe…»).
func TestConvertLongIfaceName(t *testing.T) {
	cases := []struct{ in, want string }{
		// 9500: etherchannel detail даёт «Fif…», cdp entry — «FiftyGigE…».
		{"Fif1/0/1", "Fi1/0/1"},
		{"FiftyGigE2/0/39", "Fi2/0/39"},
		{"FiftyGigE1/0/63", "Fi1/0/63"}, // форма из sh arp
		{"TenGigabitEthernet1/0/2", "Te1/0/2"},
		// 4500: etherchannel detail — «Te…», cdp entry и mac — длинные имена.
		{"Te1/1/1", "Te1/1/1"},
		{"Te1/2/0/15", "Te1/2/0/15"}, // форма из sh mac address-table
		{"TenGigabitEthernet1/1/13", "Te1/1/13"},
		{"TenGigabitEthernet2/1/26", "Te2/1/26"},
		{"TenGigabitEthernet2/2/0/2", "Te2/2/0/2"},
		// Табличная форма «sh cdp neighbors» («Ten 1/1/27») нами не парсится,
		// но всё равно сходится с длинной формой.
		{"Ten 1/1/27", "Te1/1/27"},
		// TwentyFiveGigE* → «Twe…» (ветвь reTwe); краткая «Twe…» не меняется.
		{"TwentyFiveGigE2/0/18", "Twe2/0/18"},
		{"TwentyFiveGigE1/0/16", "Twe1/0/16"}, // cdp entry на 9500
		{"Twe1/0/1", "Twe1/0/1"},              // etherchannel detail на 9500
		// Nexus-стиль: «Ethernet1/26» (встречается в Port ID; для сопоставления
		// используется только Locface, но нормализация должна быть детерминированной).
		{"Ethernet1/26", "Et1/26"},
		// Прочее.
		{"GigabitEthernet1/0/9", "Gi1/0/9"},
		{"GigabitEthernet0/0", "Gi0/0"},
		{"GigabitEthernet2/0/48", "Gi2/0/48"},
		{"Gi0/1", "Gi0/1"},
		{"Port-channel14", "Po14"},
		{"Po14", "Po14"},
		{"", ""},
	}
	for _, c := range cases {
		if got := ConvertLongIfaceName(c.in); got != c.want {
			t.Errorf("ConvertLongIfaceName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
