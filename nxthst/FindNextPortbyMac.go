package nxthst

import (
	"fmt"
	"strings"
)

type LocMacLineData struct {
	vlan  string
	mac   string
	iface string
}

func NewLocMacLineData(
	vlan string,
	mac string,
	iface string,
) *LocMacLineData {

	return &LocMacLineData{
		vlan:  vlan,
		mac:   mac,
		iface: iface,
	}
}

// FindNextPortbyMac по локальному интерфейсу и выводу CDP/etherchannel
// находит удалённый хост. Возвращает found (хост найден), remoteHost (имя
// хоста в нижний регистр) и anomaly — отдельный признак аомалии.
//
// Для обычного порта хост берется из первой CDP-записи с совпавшим Locface.
//
// Для Port-Channel несколько физических портов группы обычно ведут к ОДНОМУ
// соседу (это видно и в CDP — одна и та же Device ID на разных интерфейсах);
// такие записи одним логическим линком — сосед возвращается один, аомалии нет,
// даже если в CDP виден только один из портов группы. Если порты одной группы
// видны разным Device ID (напр. vPC-пара Nexus на разных портах) — это всё
// равно ОДНА логическая сущность: Port-Channel сознательно собран сетевым
// инженером, а не случайное совпадение. Поэтому разные хосты на портах Po не
// считаются аомалией — линк возвращается найденным (found=true), чтобы его
// можно было дальше проходить, а представительный хост — первый по номеру
// порта. anomaly теперь всегда false и зарезервлен на будущие сигналы.
//
// Detail — человечочитаемое объяснение решения для отладки: какие хосты и на
// какие портах видны через интерфейс, или «no CDP match», если совпадений нет.
func FindNextPortbyMac(txtlines []string, fmi *LocMacLineData) (found bool, remoteHost string, anomaly bool, detail string) {

	// Найденный интерфейс на текущем хосте
	curriface := ConvertLongIfaceName(fmi.iface)

	// Массив структур с данными по CDP
	var cdpinfos []CdpLineData

	// Массив структур с данными по Port-Channel
	var pchinfos []PrtChlInfo
	// Признак что port соседа указано ка Port-Channel
	var nextpch bool

	// Признак найденного совпадения по CDP
	var cdpmathfound bool

	//fmt.Println("Test parsing cisco CDP")
	cdpinfos = parsecdp(txtlines)

	if strings.HasPrefix(fmi.iface, "Port-channel") || strings.HasPrefix(fmi.iface, "Po") {
		//fmt.Println("Test parsing cisco Port-Channel")
		pchinfos = parseprtch(txtlines)
		nextpch = true
	}

	// print debug
	//fmt.Println(fmi)
	//fmt.Println(curriface)
	//fmt.Println(cdpinfos)
	//if len(pchinfos) > 0 {
	//fmt.Println("+-+-+-+-+-+-")
	//fmt.Println(pchinfos)
	//}
	//fmt.Println("---=== -------------------- ===---")
	var hstremote string

	if nextpch {
		// Собираем уникальные хосты (в порядке появления) и порты, на которых
		// каждый из них видны через этой Port-Channel. Один и тот же сосед на
		// разных портах — один логический линк (аномалии нет); аомалием считаем
		// только случай, когда порты одной_group ведут к РАЗНЫМ хостам (напр.
		// vPC — два комутаторы-пиры видны разным Device ID на разных портах).
		var order []string
		seen := make(map[string]bool)
		hostPorts := make(map[string][]string)
		for _, pccdpinfo := range pchinfos {
			if strings.EqualFold(curriface, pccdpinfo.GroupID) {
				for _, cdpinfo := range cdpinfos {
					for _, groupport := range pccdpinfo.GroupPorts {
						if strings.EqualFold(cdpinfo.Locface, groupport) {
							cdpmathfound = true
							if !seen[cdpinfo.Remname] {
								seen[cdpinfo.Remname] = true
								order = append(order, cdpinfo.Remname)
							}
							hostPorts[cdpinfo.Remname] = append(hostPorts[cdpinfo.Remname], groupport)
						}
					}
				}
			}
		}
		// Т.к. Port-Channel не найден или ни один её порт не совпал с CDP —
		// хост не определён; не отдаём пустое имя как найденное.
		if !cdpmathfound {
			detail = fmt.Sprintf("%s: no CDP match", curriface)
			return false, "", false, detail
		}
		var parts []string
		for _, h := range order {
			parts = append(parts, fmt.Sprintf("%s (%s)", h, strings.Join(hostPorts[h], ", ")))
		}
		detail = fmt.Sprintf("%s: %s", curriface, strings.Join(parts, ", "))
		// Разные хосты на портах одной группы (напр. vPC) — это ОДНА логическая
		// сущность: Port-Channel сознательно собран сетевым инженером, а не
		// случайное совпадение. Считаем линк найденным, не аомалией, и
		// возвращаем представительный хост (первый по номеру порта), чтобы его
		// можно дальше проходить и не упустить комутаторы за этой парой.
		hstremote = order[0]
	} else { // Если это не Port-Channel, а обычный порт.

		// Бежим по CDP
		for _, cdpinfo := range cdpinfos {
			if strings.EqualFold(curriface, cdpinfo.Locface) {
				hstremote = cdpinfo.Remname
				cdpmathfound = true
				break
			}
		}
		if !cdpmathfound {
			detail = fmt.Sprintf("%s: no CDP match", curriface)
			return false, "", false, detail
		}
		detail = fmt.Sprintf("%s: %s", curriface, hstremote)
	}
	return true, strings.ToLower(hstremote), false, detail

}
