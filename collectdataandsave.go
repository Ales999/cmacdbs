package main

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ales999/cisaccs/v2"
	"github.com/ales999/cmacdbs/nxthst"
	"go.etcd.io/bbolt"
)

type switchResult struct {
	data SwitchMACData
	err  error
}

// macLocation — где именно (коммутатор + интерфейс) был замечен MAC-адрес.
type macLocation struct {
	switchName string
	iface      string
}

// linkReasonResult — результат классификации линк-MAC: какие порты/хосты
// относятся к внешней (external) и внутренней (internal) категориям.
type linkReasonResult struct {
	isExternal bool
	extLoc     macLocation
	extHost    string
	isInternal bool
	intLoc     macLocation
	intHost    string
}

// sviSeenUpdate — изменение метки видимости MAC на VLAN коммутатора за запуск.
type sviSeenUpdate struct {
	switchID string
	vlanID   int
	hasMac   bool
	now      time.Time
}

// sviEmptyDelete — ключ SVI, который надо убрать из пустых (VLAN снова занят).
type sviEmptyDelete struct {
	switchID string
	vlanID   int
}

// emptySVIEntry — пустой SVI: комутатор, номер VLAN и описание интерфейса.
type emptySVIEntry struct {
	switchID string
	vlanID   int
	svi      cisaccs.IntDescSVI
}

// switchCollectCmds — набор команд, выполняемый на коммутаторе в рамках одного
// SSH-соединения. Индексы результатов жёстко привязаны к порядку команд —
// менять порядок без обновления splitCisCmdResults.
var switchCollectCmds = []string{
	"sh mac address-table",
	"sh int description | b ^Vl",
	"sh etherchannel detail | i Group:|Port:",
	"sh cdp entry * | i Device|Interface",
	"sh arp",
}

// splitCisCmdResults раскладывает результаты команд коммутатора по выходам:
// MAC-таблица (0), описания интерфейсов (1), etherchannel + CDP вместе (2+3,
// парсятся nxthst.FindNextPortbyMac из одного массива), ARP-таблица (4).
// Ошибка выполнения отдельной команды не прерывает обработку — её вывод пуст.
func splitCisCmdResults(results []cisaccs.CisCmdResult) (output1, output2, cdpOut, arpOut []string) {
	if len(results) != len(switchCollectCmds) {
		return
	}
	output1 = results[0].Lines
	output2 = results[1].Lines
	cdpOut = make([]string, 0, len(results[2].Lines)+len(results[3].Lines))
	cdpOut = append(cdpOut, results[2].Lines...)
	cdpOut = append(cdpOut, results[3].Lines...)
	arpOut = results[4].Lines
	return
}

func collectFromSwitch(acc *cisaccs.CisAccount, swName string) switchResult {
	debugf("Connecting to switch %s", swName)

	// Все команды выполняются в одной SSH-сессии на коммутатор.
	// ARP-таблица содержит привязку IP -> MAC, которую нельзя получить из
	// таблицы MAC-адресов. Нужна, чтобы сохранить IP для конечных точек.
	results, err := acc.OneCisExecuteSshPerCmd(swName, cli.PortSsh, switchCollectCmds)
	if err != nil {
		return switchResult{err: fmt.Errorf("switch %s: %w", swName, err)}
	}
	for _, res := range results {
		if res.Err != nil {
			debugf("switch %s: command %q failed: %v", swName, res.Cmd, res.Err)
		}
	}

	output1, output2, cdpOut, arpOut := splitCisCmdResults(results)

	parsedMacs := cisaccs.CisGetAllMacEntries(output1)
	sviList := cisaccs.ParseIntDescSVI(output2)
	cdpMap := parseCDPNeighbors(cdpOut)

	return switchResult{
		data: SwitchMACData{
			SwitchName:   swName,
			MACs:         parsedMacs,
			SVIs:         sviList,
			CDPNeighbors: cdpMap,
			CDPLines:     cdpOut,
			ARP:          arpOut,
			SelfMacs:     parseSelfMacs(output1),
		},
	}
}

// linkMACReason классифицирует MAC, который виден только на линк-портах (без
// конечной точки на access-порту). Возвращает, ведёт ли хотя бы один линк за
// пределами управляемой области (external) и/или в управляемую область
// (internal — маршрутизатор, где sh mac пуст, или устройство, от которого не
// смогли получить данные). Для каждого случая возвращается первый подходящий
// порт. Если портов нет — оба флага остаются false.
//
// Ограничение: линк без записи CDP классифицируется как external. Это сознатель-
// ный консервативный выбор — «no CDP» охватывает два разных случая: управляемый
// сосед с выключенным CDP и неуправляемое устройство/сервер за линком, куда CDP
// не достаёт. Перевод всех «no CDP» в internal wrongly отнёс бы к управляемой
// области и неуправляемые устройства, поэтому по умолчанию выбран external.
// Рост внешних MAC в отчёте может быть артефактом выключенного CDP на соседях —
// это следует иметь в виду при интерпретации метрики (см. REVIEW.md п.7).
func linkMACReason(linkLocs []macLocation, cdpLinesBySwitch map[string][]string, hostNamesSet map[string]bool) linkReasonResult {
	var res linkReasonResult
	var debugCount int
	cache := make(map[string]bool)
	isManaged := func(loc macLocation) (bool, string) {
		key := loc.switchName + "|" + loc.iface
		if v, ok := cache[key]; ok {
			return v, ""
		}
		found, remote, anomaly, detail := nxthst.FindNextPortbyMac(cdpLinesBySwitch[loc.switchName], nxthst.NewLocMacLineData("", "", loc.iface))
		managed := found && hostNamesSet[strings.ToLower(remote)]
		if debugCount < 15 {
			debugf("link-only %s/%s -> CDP found=%v host=%q managed=%v anomaly=%v — %s", loc.switchName, loc.iface, found, remote, managed, anomaly, detail)
			debugCount++
		}
		cache[key] = managed
		return managed, remote
	}
	for _, loc := range linkLocs {
		managed, remote := isManaged(loc)
		if managed {
			if !res.isInternal {
				res.isInternal = true
				res.intLoc = loc
				res.intHost = remote
			}
		} else if !res.isExternal {
			res.isExternal = true
			res.extLoc = loc
			res.extHost = remote
		}
	}
	return res
}

// etherChannelIfaceNames извлекает имена интерфейсов Port-Channel из вывода
// `sh etherchannel detail | i Group:|Port:`: имена групп (Group: N) и
// участников (Port: X).
func etherChannelIfaceNames(lines []string) []string {
	var out []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "Group:"):
			rest := strings.TrimSpace(strings.TrimPrefix(t, "Group:"))
			if rest != "" && strings.Trim(rest, "0123456789") == "" {
				out = append(out, "Po"+rest)
			}
		case strings.HasPrefix(t, "Port:"):
			p := strings.TrimSpace(strings.TrimPrefix(t, "Port:"))
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// buildLinkIfaceBySwitch строит индекс линковых интерфейсов: switch ->
// множество канонических имён интерфейсов, которые являются линками —
// локальные интерфейсы CDP-соседей этого комутатора (CDPNeighbors) и
// участники/группы Port-Channel (вывод etherchannel detail в CDPLines).
func buildLinkIfaceBySwitch(allCollected []SwitchMACData) map[string]map[string]bool {
	sets := make(map[string]map[string]bool)
	for _, data := range allCollected {
		set := sets[data.SwitchName]
		if set == nil {
			set = make(map[string]bool)
			sets[data.SwitchName] = set
		}
		for iface := range data.CDPNeighbors {
			set[nxthst.ConvertLongIfaceName(strings.TrimSpace(iface))] = true
		}
		for _, p := range etherChannelIfaceNames(data.CDPLines) {
			set[nxthst.ConvertLongIfaceName(strings.TrimSpace(p))] = true
		}
	}
	return sets
}

// isLinkPortLocation сообщает, является ли локация (switch, iface) линковой:
// порт по имени (portIsLink) или известен как линковый для этого комутатора
// (CDP-соседи, Port-Channel участники).
func isLinkPortLocation(switchName, iface string, linkIfaceBySwitch map[string]map[string]bool) bool {
	if portIsLink(iface) {
		return true
	}
	if set := linkIfaceBySwitch[switchName]; set != nil {
		return set[nxthst.ConvertLongIfaceName(strings.TrimSpace(iface))]
	}
	return false
}

// selectMacEndpoint выбирает конечную точку MAC: первый локация, не являющаяся
// линковой (access-порт). Все линк-порты собираются в linkLocs.
func selectMacEndpoint(locations []macLocation, linkIfaceBySwitch map[string]map[string]bool) (*macLocation, []macLocation) {
	var endpoint *macLocation
	var linkLocs []macLocation
	for i := range locations {
		loc := locations[i]
		if isLinkPortLocation(loc.switchName, loc.iface, linkIfaceBySwitch) {
			linkLocs = append(linkLocs, loc)
			continue
		}
		endpoint = &locations[i]
		break
	}
	return endpoint, linkLocs
}

func collectDataAndSave() {
	scanMu.Lock()
	if isScanning {
		fmt.Println("Already scanning, skipping.")
		scanMu.Unlock()
		return
	}
	isScanning = true
	scanMu.Unlock()
	defer func() {
		scanMu.Lock()
		isScanning = false
		scanMu.Unlock()
	}()

	// Единая временная метка на весь запуск: не вызываем time.Now() на каждый MAC
	// и держим все временные метки записей согласованными.
	now := time.Now()

	cisFile := cli.CisFileName
	pwdFile := cli.PwdFileName

	acc := cisaccs.NewCisAccount(cisFile, pwdFile)

	allHostsData, err := acc.GetHostsDataByHostName()
	if err != nil {
		log.Printf("Warning: could not load hosts data: %v", err)
	}

	hostNamesSet := make(map[string]bool)
	for _, h := range allHostsData {
		hostNamesSet[strings.ToLower(h.NameDev)] = true
	}

	var (
		mu                sync.Mutex
		allCollected      []SwitchMACData
		visited           = make(map[string]bool)
		queue             []string
		emptySVIs         []emptySVIEntry
		discoveredManaged = make(map[string]bool)
		sviSeenUpdates    []sviSeenUpdate
		emptySVIDeletes   []sviEmptyDelete
	)

	for _, sw := range rootSwitches {
		visited[strings.ToLower(sw)] = true
		queue = append(queue, strings.ToLower(sw))
	}

	for len(queue) > 0 {
		var batchWg sync.WaitGroup
		currentBatch := queue

		resultCh := make(chan switchResult, len(currentBatch))

		for _, swNameRaw := range currentBatch {
			swName := swNameRaw
			batchWg.Add(1)
			go func(name string) {
				defer batchWg.Done()
				resultCh <- collectFromSwitch(acc, name)
			}(swName)
		}

		batchWg.Wait()
		close(resultCh)

		var batchNewQueue []string
		for res := range resultCh {
			if res.err != nil {
				log.Printf("Error collecting from switch: %v", res.err)
				continue
			}
			mu.Lock()
			allCollected = append(allCollected, res.data)

			vlansWithMacs := vlanSet(res.data.MACs)
			arpByVlan := arpMacsByVlan(res.data.ARP)
			for _, sv := range res.data.SVIs {
				if sv.Status != "up" || sv.Protocol != "up" {
					continue
				}
				if sviVlanOccupied(vlansWithMacs, arpByVlan, sv.VlanID) {
					// VLAN занят динамическим MAC или устройством по ARP — обновляем
					// метку видимости и убираем SVI из пустых, если был помечен.
					sviSeenUpdates = append(sviSeenUpdates, sviSeenUpdate{switchID: res.data.SwitchName, vlanID: sv.VlanID, hasMac: true, now: now})
					emptySVIDeletes = append(emptySVIDeletes, sviEmptyDelete{switchID: res.data.SwitchName, vlanID: sv.VlanID})
				} else {
					// Кандидат в пустые: метка видимости, время первого наблюдения.
					sviSeenUpdates = append(sviSeenUpdates, sviSeenUpdate{switchID: res.data.SwitchName, vlanID: sv.VlanID, hasMac: false, now: now})
					emptySVIs = append(emptySVIs, emptySVIEntry{switchID: res.data.SwitchName, vlanID: sv.VlanID, svi: sv})
				}
			}

			for _, neighbor := range res.data.CDPNeighbors {
				nh := strings.ToLower(neighbor.NeighborHostname)
				if !visited[nh] && hostNamesSet[nh] {
					visited[nh] = true
					batchNewQueue = append(batchNewQueue, nh)
					discoveredManaged[nh] = true
					debugf("Discovered downstream switch %s via CDP on %s (%s)", nh, res.data.SwitchName, neighbor.LocalInterface)
				}
			}
			mu.Unlock()
		}

		queue = batchNewQueue
	}

	// Применяем метки видимости MAC по VLAN единым транктом (из BFS).
	if err := applySVISeenUpdates(sviSeenUpdates); err != nil {
		log.Printf("Error applying SVI seen tracking: %v", err)
	}

	// Помечаем пустыми только те SVI, что без MAC уже больше месяца.
	var confirmedEmptySVIs []emptySVIEntry
	for _, e := range emptySVIs {
		if !sviIsEmptyConfirmed(e.switchID, e.vlanID, now) {
			continue
		}
		if err := saveEmptySVI(e.switchID, e.vlanID, e.svi); err != nil {
			log.Printf("Error saving empty SVI: %v", err)
			continue
		}
		confirmedEmptySVIs = append(confirmedEmptySVIs, e)
	}
	// Убираем из пустых VLAN, которые вновь заняты динамическим MAC.
	for _, d := range emptySVIDeletes {
		if err := deleteEmptySVI(d.switchID, d.vlanID); err != nil {
			log.Printf("Error deleting empty SVI: %v", err)
		}
	}

	var totalMacs int
	var newCount, changeCount, unchangedCount int
	var ipCount int

	// Deterministic order: sort collected data by switch name so that the "first"
	// switch seen for a given MAC is stable across runs (avoids nondeterministic
	// trunk-duplicate churn).
	sort.Slice(allCollected, func(i, j int) bool {
		if allCollected[i].SwitchName == allCollected[j].SwitchName {
			return false
		}
		return allCollected[i].SwitchName < allCollected[j].SwitchName
	})

	// Индекс CDP+etherchannel по коммутаторам: switch -> линии вывода. Нужен
	// для резолвинга линк-портов до соседнего хоста через nxthst.
	cdpLinesBySwitch := make(map[string][]string)
	for _, data := range allCollected {
		cdpLinesBySwitch[data.SwitchName] = data.CDPLines
	}

	// Индекс линковых интерфейсов по коммутаторам: switch -> множество
	// канонических имён интерфейсов, которые являются линками (CDP-соседи
	// этого комутатора или участники/группы Port-Channel). Нужен для
	// выбора конечной точки MAC: транк-порты без CDP не распознаются
	// по имени (portIsLink).
	linkIfaceBySwitch := buildLinkIfaceBySwitch(allCollected)

	// Суммарные линии `sh arp` всех коммутаторов. Нужны, чтобы привязать IP к
	// MAC конечной точки: таблица MAC-адресов IP не содержит, привязка — в
	// ARP-таблице того устройства, которое является шлюзом для VLAN хоста.
	var allArpLines []string
	for _, data := range allCollected {
		allArpLines = append(allArpLines, data.ARP...)
	}
	// Индекс MAC→IP строится один раз (O(N)), чтобы резолвинг IP для каждого из
	// тысяч уникальных MAC был O(1), а не сканированием всех ARP-линий каждый
	// раз — иначе это O(N*M) и основная причина замедления после добавления ARP.
	arpIpByMac := buildArpIpIndex(allArpLines)

	// Владельцы «своих» MAC (SVI-шлюз / базовый MAC): mac -> локация на комутаторе,
	// где он static на Switch/Local/CPU. Строится по всем комутаторам, чтобы
	// закреплять self-MAC за комутатором-владельцем, а не показывать его
	// «перемещение» между нисходящими, где тот же MAC обучается dynamic на линк-портах.
	selfMacByMac := make(map[string]macLocation)
	for _, data := range allCollected {
		for mac, iface := range data.SelfMacs {
			selfMacByMac[mac] = macLocation{switchName: data.SwitchName, iface: iface}
		}
	}

	// First pass: собрать все локации (switch, порт) для каждого MAC.
	type macInfo struct {
		locations []macLocation
		switchSet map[string]bool
	}
	macInfos := make(map[string]*macInfo)
	for _, data := range allCollected {
		for _, m := range data.MACs {
			// Ключ нормализуем через macToKey (нижний регистр, без любых
			// разделителей — «:», «-», «», пробел), иначе один и тот же MAC в
			// разных форматах на разных платформах (4500 — 0e55.6c89.a819,
			// 9k/9500 — f4339234d502) посчитается за два разных.
			macAddr := macToKey(m.GetMac())
			loc := macLocation{switchName: data.SwitchName, iface: m.GetIface()}
			info, exists := macInfos[macAddr]
			if !exists {
				macInfos[macAddr] = &macInfo{
					locations: []macLocation{loc},
					switchSet: map[string]bool{data.SwitchName: true},
				}
			} else {
				info.locations = append(info.locations, loc)
				info.switchSet[data.SwitchName] = true
			}
		}
	}

	// MACы, известные только из ARP-таблицы (не встречались в таблицах
	// MAC-адресов ни на одном коммутаторе). Их тоже записываем в базу
	// («не найденные»), чтобы поиск по IP и по MAC находил их.
	arpOnlyMacs := make(map[string]bool)
	for k := range arpIpByMac {
		macAddr := macToKey(k)
		if _, ok := macInfos[macAddr]; !ok {
			arpOnlyMacs[macAddr] = true
		}
	}

	// Second pass: классификация каждого уникального MAC.
	type updateEntry struct {
		macAddr string
		record  MacRecord
	}
	var updates []updateEntry

	macAddrs := make([]string, 0, len(macInfos)+len(arpOnlyMacs))
	for macAddr := range macInfos {
		macAddrs = append(macAddrs, macAddr)
	}
	for macAddr := range arpOnlyMacs {
		macAddrs = append(macAddrs, macAddr)
	}
	sort.Strings(macAddrs)

	var unfoundCount int
	var internalCount int
	var unfoundIpCount int
	// Накапливаем «не найденные» MAC, чтобы выписать их одним транзактом (см.
	// batch write ниже), а не по одному db.Update на MAC.
	var unfoundRecords []UnfoundRecord

	for _, macAddr := range macAddrs {
		info := macInfos[macAddr]
		totalMacs++

		// Ищем конечную точку — первый MAC на access-порту. Оставшиеся
		// локации — линк-порты (ведут к другому коммутатору/устройству).
		// info может быть nil для MAC, известных только из ARP.
		var endpoint *macLocation
		var linkLocs []macLocation
		if info != nil {
			endpoint, linkLocs = selectMacEndpoint(info.locations, linkIfaceBySwitch)
		}

		// «Свой» MAC комутатора (SVI-шлюз / базовый MAC) не должен «перемещаться»
		// между нисходящими — закрепляем его за комутатором-владельцем (где он
		// static на Switch/Local/CPU). Это переопределяет найденную локацию, в т.ч.
		// если у MAC не было access-локаций (endpoint == nil).
		if sm, ok := selfMacByMac[macAddr]; ok {
			endpoint = &macLocation{switchName: sm.switchName, iface: sm.iface}
		}

		// MAC известен только из ARP (не встречался в таблицах MAC-адресов)
		// и не является «собственным» MACом комутатора: конца нет —
		// записываем как «не найденный» с IP из ARP.
		if info == nil && endpoint == nil {
			ip := resolveArpIP(arpIpByMac, macAddr)
			if ip != "" {
				unfoundIpCount++
			}
			unfoundCount++
			unfoundRecords = append(unfoundRecords, UnfoundRecord{
				MacAddress: macAddr,
				Reason:     "external",
				IP:         ipOrUnknown(ip),
				LastSeen:   now,
			})
			continue
		}

		if endpoint != nil {
			// MAC найден: конечная точка на access-порту. Записываем в MacHistory.
			// Ошибка чтения (напр. таймаут bbolt db.View) не должна ронять программу
			// на ~50k MAC — берём пустой рекорд, чтобы не дерёнить nil.
			existing, err := loadMacRecord(macAddr)
			if err != nil {
				log.Printf("Error loading MAC record %s: %v", macAddr, err)
				existing = &MacRecord{}
			}

			// Привязываем IP-адрес из ARP-таблицы. Таблица MAC-адресов IP не
			// содержит, поэтому ищем MAC в суммарных ARP-линиях.
			ip := resolveArpIP(arpIpByMac, macAddr)
			if ip != "" {
				ipCount++
			}

			newVisit := Visit{
				SwitchID:  endpoint.switchName,
				Port:      endpoint.iface,
				Timestamp: now,
			}
			if existing.MacAddress != "" && strings.EqualFold(existing.Current.SwitchID, endpoint.switchName) && strings.EqualFold(existing.Current.Port, endpoint.iface) {
				unchangedCount++
			} else if existing.MacAddress != "" {
				if len(existing.History) >= 3 {
					existing.History = existing.History[:2]
				}
				// Текущее местоположение из старой записи не должно попасть в
				// историю, если это линковый порт: такое «текущее» место могло
				// появиться при ошибочном классификации (trunk-порт без CDP
				// распознавался как конечная точка), а не как реальная
				// остановка MAC.
				if !isLinkPortLocation(existing.Current.SwitchID, existing.Current.Port, linkIfaceBySwitch) {
					existing.History = append([]Visit{existing.Current}, existing.History...)
				}
				changeCount++
			} else {
				newCount++
			}
			existing.MacAddress = macAddr
			// IP обновляем только если привязка найдена сейчас: иначе сохраняем
			// прежнее значение (реальное IP из прошлого запуска не стираем).
			// Для записи без IP проставляем плейсхолдер ipUnknown.
			if ip != "" {
				existing.IP = ip
			} else if existing.IP == "" {
				existing.IP = ipUnknown
			}
			existing.Current = newVisit
			updates = append(updates, updateEntry{macAddr: macAddr, record: *existing})
		} else {
			// Конечной точки нет — все локация на линк-портах. Резолвим каждый
			// порт через CDP: если линк ведет в управляемую область (сосед в
			// hosts.yaml) — это internal (роутер/устройство без данных), иначе
			// external — за пределами сети.
			reason := linkMACReason(linkLocs, cdpLinesBySwitch, hostNamesSet)
			// Даже без конечной точки MAC часто резолвится в IP через ARP (напр.
			// сервер за линком). Сохраняем IP, чтобы он отображался в поиске.
			ip := resolveArpIP(arpIpByMac, macAddr)
			if ip != "" {
				unfoundIpCount++
			}
			if reason.isExternal {
				unfoundCount++
				unfoundRecords = append(unfoundRecords, UnfoundRecord{
					MacAddress: macAddr,
					LastSwitch: reason.extLoc.switchName,
					LastPort:   reason.extLoc.iface,
					Neighbor:   reason.extHost,
					Reason:     "external",
					IP:         ipOrUnknown(ip),
					LastSeen:   now,
				})
			} else if reason.isInternal {
				internalCount++
				unfoundRecords = append(unfoundRecords, UnfoundRecord{
					MacAddress: macAddr,
					LastSwitch: reason.intLoc.switchName,
					LastPort:   reason.intLoc.iface,
					Neighbor:   reason.intHost,
					Reason:     "internal",
					IP:         ipOrUnknown(ip),
					LastSeen:   now,
				})
			}
		}
	}

	// Batch write all updates in one transaction
	if err := db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketName)
		if err != nil {
			return err
		}
		for _, u := range updates {
			data, err := json.Marshal(u.record)
			if err != nil {
				log.Printf("Error marshaling MAC %s: %v", u.macAddr, err)
				continue
			}
			if err := b.Put([]byte(macToKey(u.macAddr)), data); err != nil {
				log.Printf("Error saving MAC %s: %v", u.macAddr, err)
			}
		}
		return nil
	}); err != nil {
		log.Printf("Error batch writing MAC records: %v", err)
	}

	// Batch write all unfound records in one transaction. Логика insert-once
	// повторяет saveUnfoundMAC: новый MAC добавляется, существующий —
	// обновляется (LastSeen/LastSwitch/LastPort/Reason/Neighbor/IP).
	if err := db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(unfoundBucket)
		if err != nil {
			return err
		}
		for _, rec := range unfoundRecords {
			key := []byte(macToKey(rec.MacAddress))
			var cur UnfoundRecord
			if existing := b.Get(key); existing != nil {
				if err := json.Unmarshal(existing, &cur); err != nil {
					return err
				}
			}
			// Логика insert-once (FirstSeen/обновление полей) вынесена в mergeUnfoundRecord.
			data, err := json.Marshal(mergeUnfoundRecord(cur, rec))
			if err != nil {
				return err
			}
			if err := b.Put(key, data); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		log.Printf("Error batch writing unfound MAC records: %v", err)
	}

	// Топология: снимок CDP-соседей каждого коммутатора (перезаписывается).
	// Накапливаем снимки и пишем одним транзактом (saveTopologySwitches), а не
	// по db.Update на коммутатор.
	scannedSet := make(map[string]bool, len(allCollected))
	var topoSnapshots []TopologySwitch
	for _, d := range allCollected {
		scannedSet[d.SwitchName] = true
		topoSnapshots = append(topoSnapshots, buildTopology(d, hostNamesSet, now))
	}
	if err := saveTopologySwitches(topoSnapshots); err != nil {
		log.Printf("Error saving topology: %v", err)
	}
	// В управляемую область считаем и сканируемые, и объявленные соседями в CDP.
	knownNow := make(map[string]bool, len(scannedSet)+len(discoveredManaged))
	for k := range scannedSet {
		knownNow[k] = true
	}
	for k := range discoveredManaged {
		knownNow[k] = true
	}
	if err := reconcileTopology(knownNow); err != nil {
		log.Printf("Error reconciling topology: %v", err)
	}

	var totalParsed int
	for _, d := range allCollected {
		totalParsed += len(d.MACs)
	}

	// Сводим итоги запуска. Сводку в базу (statsBucket, ключ "latest") пишем
	// только если реально отсканировали хотя бы один комутатор: иначе запуск из
	// cron без правильных env собрал 0 комутаторов и затёр сводку «в ноль». При
	// 0 комутаторов лишь обновляем LastScanTime, сохраняя старые числа и дату
	// последнего успешного скана — так видно, что сбор запускался, но ничего не
	// собрал, а статистика по-прежнему за последний успешный скан.
	candidateDate, confirmedDate := time.Time{}, time.Time{}
	if len(allCollected) > 0 {
		candidateDate, confirmedDate = now, now
	}
	stats := CollectStats{
		ScanTime:              now,
		LastScanTime:          now,
		SwitchesCollected:     len(allCollected),
		TotalParsed:           totalParsed,
		UniqueMacs:            totalMacs,
		EmptySVICandidate:     len(emptySVIs),
		EmptySVICandidateDate: candidateDate,
		EmptySVIConfirmed:     len(confirmedEmptySVIs),
		EmptySVIConfirmedDate: confirmedDate,
		NewMacs:               newCount,
		ChangedMacs:           changeCount,
		UnchangedMacs:         unchangedCount,
		UnfoundMacs:           unfoundCount,
		InternalMacs:          internalCount,
		UnfoundIpCount:        unfoundIpCount,
		EndpointIpCount:       ipCount,
		EmptySVIs:             toSviSummaryList(emptySVIs),
		ConfirmedEmptySVIs:    toSviSummaryList(confirmedEmptySVIs),
	}
	if err := saveCollectStats(stats); err != nil {
		log.Printf("Ошибка сохранения сводки сбора данных: %v", err)
		return
	}
	// Успешный скан (хотя бы один комутатор) — сводка уже записана целиком.
	if len(allCollected) > 0 {
		return
	}
	// 0 комутаторов: не обнуляем старые числа, лишь фиксируем время запуска.
	existing, err := loadCollectStats()
	if err != nil {
		log.Printf("Ошибка чтение прежней сводки: %v", err)
		return
	}
	if existing != nil {
		existing.LastScanTime = now
		if err := saveCollectStats(*existing); err != nil {
			log.Printf("Ошибка сохранения сводки сбора данных: %v", err)
		}
		return
	}
	// Первый запуск и 0 комутаторов — пишем лишь LastScanTime, чтобы было видно,
	// что сбор запускался, но ничего не собрал.
	if err := saveCollectStats(CollectStats{LastScanTime: now}); err != nil {
		log.Printf("Ошибка сохранения сводки сбора данных: %v", err)
	}
}

// statsBucket — бакет последней сводки сбора данных (один ключ "latest").
var statsBucket = []byte("CollectStats")

// sviSummaryEntry — компактное сериализуемое представление пустого SVI для
// хранения сводки в базе (у emptySVIEntry поля несериализуемые).
type sviSummaryEntry struct {
	SwitchID  string `json:"switch_id"`
	Interface string `json:"interface"`
}

// CollectStats — сводка результатов одного запуска сбора данных. Хранится в
// базе (statsBucket, ключ "latest"), чтобы статистику можно было увидеть после
// запусков в cron, когда вывод программы не виден.
type CollectStats struct {
	// ScanTime — время последнего УСПЕШНОГО скана (отсканировано >0 комутаторов).
	// Статистика в этой сводке отражает именно этот скан.
	ScanTime time.Time `json:"scan_time"`
	// LastScanTime — время последнего запуска сбора вообще (успешного или нет).
	// Нужен, чтобы отличить «скан был, но ничего не собрал» (напр. cron без env)
	// от последнего успешного скана.
	LastScanTime          time.Time         `json:"last_scan_time"`
	SwitchesCollected     int               `json:"switches_collected"`
	TotalParsed           int               `json:"total_parsed"`
	UniqueMacs            int               `json:"unique_macs"`
	EmptySVICandidate     int               `json:"empty_svi_candidate"`
	EmptySVICandidateDate time.Time         `json:"empty_svi_candidate_date"`
	EmptySVIConfirmed     int               `json:"empty_svi_confirmed"`
	EmptySVIConfirmedDate time.Time         `json:"empty_svi_confirmed_date"`
	NewMacs               int               `json:"new_macs"`
	ChangedMacs           int               `json:"changed_macs"`
	UnchangedMacs         int               `json:"unchanged_macs"`
	UnfoundMacs           int               `json:"unfound_macs"`
	InternalMacs          int               `json:"internal_macs"`
	UnfoundIpCount        int               `json:"unfound_ip_count"`
	EndpointIpCount       int               `json:"endpoint_ip_count"`
	EmptySVIs             []sviSummaryEntry `json:"empty_svi_list,omitempty"`
	ConfirmedEmptySVIs    []sviSummaryEntry `json:"confirmed_empty_svi_list,omitempty"`
}

// toSviSummaryList приводит emptySVIEntry к сериализуемому виду для хранения
// сводки в базе.
func toSviSummaryList(entries []emptySVIEntry) []sviSummaryEntry {
	out := make([]sviSummaryEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, sviSummaryEntry{SwitchID: e.switchID, Interface: e.svi.Interface})
	}
	return out
}

// saveCollectStats перезаписывает сводку сбора данных последним результатом
// (один ключ "latest"). Нужен, чтобы статистику можно был увидеть после
// запусков в cron, когда вывод программы не виден.
func saveCollectStats(stats CollectStats) error {
	data, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	return db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(statsBucket)
		if err != nil {
			return err
		}
		return b.Put([]byte("latest"), data)
	})
}

// loadCollectStats возвращает последнюю сохранённую сводку сбора данных
// (ноль, если её ещё нет в базе).
func loadCollectStats() (*CollectStats, error) {
	var rec *CollectStats
	err := db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(statsBucket)
		if b == nil {
			return nil
		}
		data := b.Get([]byte("latest"))
		if data == nil {
			return nil
		}
		rec = &CollectStats{}
		return json.Unmarshal(data, rec)
	})
	return rec, err
}

// formatCollectStats формирует текст сводки сбора данных из CollectStats — тот
// же вывод, что и при живом сборе, чтобы -s показывал ровно ту же картину.
func formatCollectStats(stats CollectStats) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n=== MAC Collection Summary ===\n")
	fmt.Fprintf(&b, "Last successful scan: %s\n", ts(stats.ScanTime))
	fmt.Fprintf(&b, "Last scan:            %s\n", ts(stats.LastScanTime))
	fmt.Fprintf(&b, "Switches collected: %d\n", stats.SwitchesCollected)
	fmt.Fprintf(&b, "Total parsed MAC entries (all switches): %d\n", stats.TotalParsed)
	fmt.Fprintf(&b, "Unique MACs found: %d\n", stats.UniqueMacs)
	fmt.Fprintf(&b, "Empty SVIs candidate (empty <%dd): %d\n", emptySVIDays, stats.EmptySVICandidate)
	fmt.Fprintf(&b, "Empty SVIs confirmed (empty >%dd): %d\n", emptySVIDays, stats.EmptySVIConfirmed)
	fmt.Fprintf(&b, "New MACs: %d\n", stats.NewMacs)
	fmt.Fprintf(&b, "Changed MACs: %d\n", stats.ChangedMacs)
	fmt.Fprintf(&b, "Unchanged MACs: %d\n", stats.UnchangedMacs)
	fmt.Fprintf(&b, "Unfound MACs (link leads outside): %d\n", stats.UnfoundMacs)
	fmt.Fprintf(&b, "Internal/interface MACs (port not found): %d\n", stats.InternalMacs)
	fmt.Fprintf(&b, "Unfound MACs with IP resolved: %d\n", stats.UnfoundIpCount)
	fmt.Fprintf(&b, "Endpoint MACs with IP resolved: %d\n", stats.EndpointIpCount)
	if len(stats.EmptySVIs) > 0 {
		fmt.Fprintf(&b, "---\nEmpty SVIs (no MACs):\n")
		for _, s := range stats.EmptySVIs {
			fmt.Fprintf(&b, "  %s - %s\n", s.SwitchID, s.Interface)
		}
	}
	if len(stats.ConfirmedEmptySVIs) > 0 {
		fmt.Fprintf(&b, "---\nEmpty confirmed SVIs (no MACs):\n")
		for _, s := range stats.ConfirmedEmptySVIs {
			fmt.Fprintf(&b, "  %s - %s\n", s.SwitchID, s.Interface)
		}
	}
	return b.String()
}

// showLastStats выводит последнюю сохранённую сводку сбора данных из базы
// (без сканирования). Нужен, чтобы увидеть статистику запусков в cron.
func showLastStats() {
	stats, err := loadCollectStats()
	if err != nil {
		log.Printf("Ошибка чтения статистики: %v", err)
		return
	}
	if stats == nil {
		fmt.Println("В базе нет сохранённой сводки сбора данных. Сначала запустите сбор данных (например, -c).")
		return
	}
	fmt.Print(formatCollectStats(*stats))
}

// showEmptySVIsBySwitch выводит пустые SVI указанного комутатора из последней
// сводки сбора данных (без сканирования) в Compact-виде vlan<N> — по одному
// комутатору на строку. Выводит только список VLAN-ов, без заголовков и
// дополнительных сообщений. Имя комутатора берётся из аргумента <search>.
func showEmptySVIsBySwitch(switchID string) {
	stats, err := loadCollectStats()
	if err != nil {
		log.Printf("Ошибка чтения статистики: %v", err)
		return
	}
	if stats == nil {
		return
	}
	sw := strings.TrimSpace(switchID)
	for _, s := range stats.EmptySVIs {
		if !strings.EqualFold(s.SwitchID, sw) {
			continue
		}
		fmt.Println(sviVlanLabel(s.Interface))
	}
}

// sviVlanLabel приводит интерфейс SVI (Vl587, Vlan587) к Compact-виду vlan<N>
// (vlan587). Нужен для компактного вывода пустых SVI (флаг -l).
func sviVlanLabel(iface string) string {
	s := strings.ToLower(strings.TrimSpace(iface))
	if strings.HasPrefix(s, "vlan") {
		return s
	}
	if strings.HasPrefix(s, "vl") {
		return "vlan" + s[2:]
	}
	return s
}
