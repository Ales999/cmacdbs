package nxthst

import (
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
// хоста в нижний регистр) и anomaly — отдельный признак аномалии.
//
// Для обычного порта хост берется из первой CDP-записи с совпавшим Locface.
//
// Для Port-Channel несколько физических портов группы обычно ведут к ОДНОМУ
// соседу (это видно и в CDP — одна и та же Device ID на разных интерфейсах);
// такие записи считаются одним логическим линком — сосед возвращается один,
// аномалии нет, даже если в CDP виден только один из портов группы. Аномалией
// считается только случай, когда порты одной группы ведут к РАЗНЫМ хостам.
//
// Аномалия не кодируется через строку результата: при ней found=false,
// remoteHost пуст, а решение об обработке принимает вызывающий код.
func FindNextPortbyMac(txtlines []string, fmi *LocMacLineData) (found bool, remoteHost string, anomaly bool) {

	// Найденный интерфейс на текущем хосте
	curriface := ConvertLongIfaceName(fmi.iface)

	// Массив структур с данными по CDP
	var cdpinfos []CdpLineData

	// Массив структур с данными по Port-Channel
	var pchinfos []PrtChlInfo
	// Признак что порт соседа указан ка Port-Channel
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
		// Собираем уникальные удалённые хосты, видимые через порты этой
		// Port-Channel. Один и тот же сосед на разных физических портах — это
		// один логический линк (аномалии нет); аномалией считаем только случай,
		// когда порты группы ведут к РАЗНЫМ хостам.
		remhosts := make(map[string]struct{})
		for _, pccdpinfo := range pchinfos {
			if strings.EqualFold(curriface, pccdpinfo.GroupID) {
				for _, cdpinfo := range cdpinfos {
					for _, groupport := range pccdpinfo.GroupPorts {
						if strings.EqualFold(cdpinfo.Locface, groupport) {
							cdpmathfound = true
							remhosts[cdpinfo.Remname] = struct{}{}
						}
					}
				}
			}
		}
		// Т.к. Port-Channel не найден или ни один её порт не совпал с CDP —
		// хост не определён; не отдаём пустое имя как найденное.
		if !cdpmathfound {
			return false, "", false
		}
		if len(remhosts) > 1 {
			return false, "", true
		}
		for h := range remhosts {
			hstremote = h
			break
		}
	} else { // Если это не Port-Channel, а обычный порт.

		// Бежим по CDP
		for _, cdpinfo := range cdpinfos {
			// print debug
			//fmt.Println(curriface, cdpinfo.Locface)

			if strings.EqualFold(curriface, cdpinfo.Locface) {
				//fmt.Println("Found match", curriface, cdpinfo.Locface)
				//fmt.Println("Next Host:", cdpinfo.Remname)
				hstremote = cdpinfo.Remname
				cdpmathfound = true
				break
			}
		}
		if !cdpmathfound {
			return false, "", false
		}

	}
	return true, strings.ToLower(hstremote), false

}
