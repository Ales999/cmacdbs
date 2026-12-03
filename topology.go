package main

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"go.etcd.io/bbolt"
)

var topologyBucket = []byte("Topology")

// topologyStaleRuns — сколько запусков подряд коммутатор должен отсутствовать
// в управляемой области (не сканироваться и не объявляться соседом в CDP),
// чтобы быть удалённым из топологии. Позволяет переживать кратковременные
// недоступности, но убивает коммутаторы, выведенные из работы.
const topologyStaleRuns = 3

// TopoNeighbor — одно ребро топологии: локальный порт коммутатора, до которого
// подключён сосед, и (если известен) порт соседа.
type TopoNeighbor struct {
	LocalInterface  string `json:"local_interface"`
	RemoteHostname  string `json:"remote_hostname"`
	RemoteInterface string `json:"remote_interface,omitempty"`
	Managed         bool   `json:"managed"`
}

// TopologySwitch — снимок CDP-топологии одного коммутатора на момент скана.
// Ключ бакета — hostname. Перезаписывается каждый запуск, поэтому
// добавление/вывод коммутаторов обрабатывается через MissRuns (reconcileTopology).
type TopologySwitch struct {
	Hostname  string         `json:"hostname"`
	ScanTime  time.Time      `json:"scan_time"`
	Neighbors []TopoNeighbor `json:"neighbors"`
	MissRuns  int            `json:"miss_runs"`
}

// buildTopology собирает запись топологии для коммутатора из его CDP-данных.
// Managed показывает, относится ли сосед к управляемой области (hosts.yaml).
// now — единая метка времени всего запуска сбора, чтобы ScanTime комутатора
// совпадал со временем в сводке сбора (stats.ScanTime/LastScanTime) и не
// «уплывал» на минуты позже time.Now() внутри этой функции.
func buildTopology(sw SwitchMACData, managed map[string]bool, now time.Time) TopologySwitch {
	t := TopologySwitch{
		Hostname:  sw.SwitchName,
		ScanTime:  now,
		Neighbors: []TopoNeighbor{},
	}
	for iface, nb := range sw.CDPNeighbors {
		t.Neighbors = append(t.Neighbors, TopoNeighbor{
			LocalInterface:  iface,
			RemoteHostname:  nb.NeighborHostname,
			RemoteInterface: nb.RemoteInterface,
			Managed:         managed[strings.ToLower(nb.NeighborHostname)],
		})
	}
	// Сортировка по локальному порту (а затем по хосту соседа) делает порядок
	// рёбер детерминированным: снимок топологии одинаковый из запуска в запуск,
	// что важно для диффа и веб-карти (range по map даёт разный порядок).
	sort.Slice(t.Neighbors, func(i, j int) bool {
		if t.Neighbors[i].LocalInterface == t.Neighbors[j].LocalInterface {
			return t.Neighbors[i].RemoteHostname < t.Neighbors[j].RemoteHostname
		}
		return t.Neighbors[i].LocalInterface < t.Neighbors[j].LocalInterface
	})
	return t
}

// saveTopologySwitch сохраняет (перезаписывает) снимок топологии коммутатора.
func saveTopologySwitch(t TopologySwitch) error {
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(topologyBucket)
		if err != nil {
			return err
		}
		return b.Put([]byte(strings.ToLower(t.Hostname)), data)
	})
}

// saveTopologySwitches пачкой перезаписывает снимки топологии коммутаторов
// (один write-транзакт вместо одного на коммутатор). Используется в
// collectDataAndSave для снижения числа транзактов и конкуренции за write-lock.
func saveTopologySwitches(snapshots []TopologySwitch) error {
	if len(snapshots) == 0 {
		return nil
	}
	return db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(topologyBucket)
		if err != nil {
			return err
		}
		for _, t := range snapshots {
			data, err := json.Marshal(t)
			if err != nil {
				return err
			}
			if err := b.Put([]byte(strings.ToLower(t.Hostname)), data); err != nil {
				return err
			}
		}
		return nil
	})
}

// reconcileTopology обновляет MissRuns у коммутаторов в топологии:
//   - доступные в текущем запуске — MissRuns=0;
//   - отсутствующие увеличивают MissRuns и удаляются после topologyStaleRuns.
func reconcileTopology(knownNow map[string]bool) error {
	return db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(topologyBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var t TopologySwitch
			if err := json.Unmarshal(v, &t); err != nil {
				return err
			}
			if knownNow[strings.ToLower(string(k))] {
				t.MissRuns = 0
			} else {
				t.MissRuns++
			}
			if t.MissRuns >= topologyStaleRuns {
				return b.Delete(k)
			}
			data, err := json.Marshal(t)
			if err != nil {
				return err
			}
			return b.Put(k, data)
		})
	})
}

// countSwitches считает оборудование в базе: проходит по Topology-бакету
// (ключ — hostname каждого коммутатора, поэтому число записей = число
// уникальных коммутаторов) и печатает общее количество и список с последним
// временем скана. Бакет пополняется каждым запуском сбора (saveTopologySwitches)
// и очищается от неактивных после topologyStaleRuns подряд пропущенных запусков,
// поэтому счёт отражает активное оборудование, которое мы реально сканировали.
func countSwitches() {
	var (
		total int
		rows  []TopologySwitch
	)
	err := db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(topologyBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_k, v []byte) error {
			var t TopologySwitch
			if err := json.Unmarshal(v, &t); err != nil {
				return nil
			}
			rows = append(rows, t)
			total++
			return nil
		})
	})
	if err != nil {
		log.Printf("Ошибка чтения топологии: %v", err)
		return
	}
	sort.Slice(rows, func(i, j int) bool {
		return strings.ToLower(rows[i].Hostname) < strings.ToLower(rows[j].Hostname)
	})
	var latest time.Time
	for _, t := range rows {
		if t.ScanTime.After(latest) {
			latest = t.ScanTime
		}
	}
	if stats, err := loadCollectStats(); err != nil {
		log.Printf("Ошибка чтения статистики: %v", err)
	} else if stats != nil && !stats.ScanTime.IsZero() {
		fmt.Printf("Last successful scan: %s\n", ts(stats.ScanTime))
	}
	fmt.Printf("=== Inventory ===\n")
	for _, t := range rows {
		if t.ScanTime.Equal(latest) {
			fmt.Printf("  %s\n", t.Hostname)
		} else {
			fmt.Printf("  %s (последний скан: %s)\n", t.Hostname, ts(t.ScanTime))
		}
	}
	fmt.Printf("Коммутаторов (оборудования) в базе: %d\n", total)
}

// applySVISeenUpdates применяет пачкой изменения видимости MAC по VLAN:
// устанавлирует FirstObserved при первом наблюдении SVI и LastMacSeen, когда
// VLAN был занят динамическим MAC.
func applySVISeenUpdates(updates []sviSeenUpdate) error {
	if len(updates) == 0 {
		return nil
	}
	return db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(sviSeenBucket)
		if err != nil {
			return err
		}
		for _, u := range updates {
			key := []byte(sviSeenKey(u.switchID, u.vlanID))
			var rec SVIVlanSeen
			if data := b.Get(key); data != nil {
				if err := json.Unmarshal(data, &rec); err != nil {
					return err
				}
			}
			if rec.FirstObserved.IsZero() {
				rec.FirstObserved = u.now
			}
			if u.hasMac {
				rec.LastMacSeen = u.now
			}
			data, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			if err := b.Put(key, data); err != nil {
				return err
			}
		}
		return nil
	})
}

// sviIsEmptyConfirmed возвращает, действительно ли SVI пуст уже больше месяца:
// VLAN наблюдали дольше месяца и динамический MAC не видели больше месяца
// (или не видели никогда).
func sviIsEmptyConfirmed(switchID string, vlanID int, now time.Time) bool {
	rec, err := loadSVIVlanSeen(switchID, vlanID)
	if err != nil {
		log.Printf("Error loading SVIVlanSeen %s/%d: %v", switchID, vlanID, err)
		return false
	}
	if rec.FirstObserved.IsZero() {
		return false
	}
	stable := time.Duration(emptySVIDays) * 24 * time.Hour
	if now.Sub(rec.FirstObserved) < stable {
		return false
	}
	if rec.LastMacSeen.IsZero() {
		return true
	}
	return now.Sub(rec.LastMacSeen) >= stable
}
