package nxthst

import (
	"strings"
)

type CdpLineData struct {
	Remname string
	Locface string
	Remface string
}

func NewCdpLineData(remname string, locface string, remface string) *CdpLineData {
	return &CdpLineData{
		Remname: remname,
		Locface: locface,
		Remface: remface,
	}

}

// parsecdp - парсинг CDP данных, команда: `sh cdp entry * | i Device|Interface`
func parsecdp(txtlines []string) []CdpLineData {

	var ret []CdpLineData

	for n, line := range txtlines {
		if len(line) == 0 {
			continue
		}

		if strings.HasPrefix(line, "Device ID") {

			// Нужна как минимум следующая строка с интерфейсом.
			if n+1 >= len(txtlines) {
				continue
			}

			// Созданим новый срез из текущей и следующей строки
			tlsts := txtlines[n : n+2]

			if len(tlsts) > 1 && strings.HasPrefix(tlsts[1], "Interface:") && strings.Contains(tlsts[1], "outgoing port") {
				cdpinfo := parseCdpLine(line, tlsts[1])
				if cdpinfo == (CdpLineData{}) {
					continue
				}

				// print debug
				//fmt.Println(cdpinfo.Remname, cdpinfo.Locface, cdpinfo.Remface)

				ret = append(ret, cdpinfo)
			}

		}

	}
	return ret
}

func parseCdpLine(idline string, ifacesline string) CdpLineData {

	/*

		cmds = append(cmds, "sh cdp entry * | i  Device|Interface")

		Device ID: MODE9500.dom.com
		Interface: TenGigabitEthernet2/3/4,  Port ID (outgoing port): TwentyFiveGigE1/0/15
		Device ID: ucsmgmtx-B.dom.com(XXXX12345XX)
		Interface: TenGigabitEthernet1/1/2,  Port ID (outgoing port): Ethernet1/33
	*/

	var hostname string

	// Парсим строку DeviceID - разложим по частям
	cuttingIdLine := strings.FieldsFunc(idline, func(r rune) bool {
		return r == ' '
	})
	if len(cuttingIdLine) < 3 || cuttingIdLine[2] == "" {
		return CdpLineData{}
	}

	hostname = cuttingIdLine[2]

	// Отрезаем серийный номер в скобках (Cisco Nexus: host(XXXXXXXX) → host).
	// Режем от первой «(», даже если скобки несбалансированы — так из
	// «ucsmgmt-A(SSI2121015E» остается только «ucsmgmt-A».
	if idx := strings.Index(hostname, "("); idx >= 0 {
		hostname = hostname[:idx]
	}

	// Уберем домен если есть, оставим только имя хоста.
	if idx := strings.Index(hostname, "."); idx >= 0 {
		hostname = hostname[:idx]
	}

	// В нижний регистр — для единообразия сравнений с hosts.yaml.
	hostname = strings.ToLower(hostname)

	// Парсим строку Interfaces - разложим по частям.
	// Ожидаем минимум 7 полей: "Interface:", локальный порт, "Port", "ID",
	// "(outgoing", "port):", удалённый порт.
	cuttingIfaces := strings.FieldsFunc(ifacesline, func(r rune) bool {
		return r == ' '
	})
	if len(cuttingIfaces) < 7 {
		return CdpLineData{}
	}
	// Удалим последнюю запятую из имени локального интерфейса, если она есть.
	var lociface = strings.TrimSuffix(cuttingIfaces[1], ",") // TrimEndSuffix(cuttingIfaces[1], ",")

	return *NewCdpLineData(hostname, ConvertLongIfaceName(lociface), ConvertLongIfaceName(cuttingIfaces[6]))

}
