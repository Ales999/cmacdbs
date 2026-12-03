### Cisco MAC DB Service (cmacdbs)

Сбор MAC-адресов с Cisco-коммутаторов с отслеживанием истории перемещений,
построением CDP-топологии и хранением всех данных в локальной bbolt-базе данных.

Программа обходит сеть от заданных root-комутаторов (BFS): опрашивает каждый
комутатор по SSH (`sh mac address-table`, `sh int description`, `sh cdp
neighbours detail`, `sh arp`), находит CDP-соседей и, если сосед управляемый
(присутствует в `hosts.yaml`), добавляет его в очередь обхода. Все результаты
сохраняются в локальную встроенную базу данных (bbolt, один файл, без
внешних зависимостей).

## Возможности

- Сбор MAC-адресов и построение истории их перемещений между портами.
- Привязка MAC → IP через ARP-таблицу комутаторов.
- Классификация «не найденных» MAC: линк в управляемую область (internal) или
  за её пределы (external).
- Определение пустых VLAN (SVI), которые без динамических MAC дольше месяца.
- Построение CDP-топологии сети и отслеживание недоступности комутаторов.
- Хранение сводки последнего сбора данных (для просмотра после запусков в cron).
- Поиск по MAC или IP в уже собранной базе.
- Подсчёт количества оборудования (комутаторов) в базе.

## Конфигурация

### Файл конфигурации программы (`--cmac-db-config`)

YAML со списком root-комутаторов и путём к базе данных и её именем:

```yaml
config:
  startsw:            # root-комутаторы, с которых начинаем обход сети (BFS)
    - core-moscow-01
    - core-spb-01
  db: /var/tmp/macs.db         # путь к файлу базы данных (если не указан или пусто → «macs.db» в текущем каталоге)
```

### Файл хостов (`hosts.yaml`)

Список управляемых устройств: имя (hostname) / группа / IP. Используется для
определения, что сосед по CDP является управляемым устройством сети.

### Файл групп (`groups.yaml`)

Имена групп / логин / пароль для SSH-доступа к комутаторам.

**Примеры** данных файлов есть в библиотеке [cisaccs](https://github.com/Ales999/cisaccs/tree/main/v2/examples/etc/cisco/)

## Переменные окружения

| Переменная    | Или через флаг    | По умолчанию                    | Описание |
|---------------|-------------------|---------------------------------|----------|
| `CIS2FILE`    | `--cis-file-name` | `/etc/cisco/hosts.yaml`         | Путь к файлу хостов (имя / группа / IP). |
| `CIS2PWDS`    | `--pwd-file-name` | `/etc/cisco/groups.yaml`        | Путь к файлу групп (имя группы / логин / пароль). |
| `CIS2MACDCFG` | `--cmac-db-config`| `/etc/cisco/cmacdbcfg.yaml`     | Путь к файлу конфигурации программы (root-комутаторы + путь к БД). |

## Запуск

```
cmacdbs [<search>] [flags]
```

`<search>` — необязательный аргумент: MAC или IP для поиска в базе.

### Флаги

| Флаг                     | Описание |
|--------------------------|----------|
| `[<search>]`             | MAC или IP для поиска в уже собранной базе. |
| `-c`, `--collect`        | Только сбор данных: сканирует устройства и сохраняет сводку в базу, без вывода статистики. Запускается по крону! |
| `-s`, `--showstats`      | Показать статистику последнего сбора данных из базы (без сканирования). |
| `-l`, `--empty-svis`     | Показать пустые SVI указанного комутатора (аргумент `<search>`) в Compact-виде `vlan<N>`, без сканирования. Выводит только список VLAN-ов. |
| `-i`, `--inventory`      | Показать количество коммутаторов (оборудования) в базе. |
| `-d`, `--debug`          | Выводить отладочные записи. |
| `-p`, `--port-ssh`       | SSH-порт для доступа к Cisco (по умолчанию `22`). |

### Примеры

```sh
# Собрать данные (запуск, например, по расписанию cron)
cmacdbs -c

# Показать сводку последнего сбора (без сканирования)
cmacdbs -s

# Сколько оборудования (комутаторов) в базе
cmacdbs -i

# Пустые SVI одного комутатора в виде vlan<N> (без сканирования)
cmacdbs -l spb9500x

# Найти MAC или IP в уже собранной базе
cmacdbs 0011.2233.4455
cmacdbs 10.0.0.1
```

## Структура базы данных

Данные хранятся в одном файле bbolt, разбитом на бакеты:

| Бакет           | Содержимое |
|-----------------|------------|
| `MacHistory`    | MAC-адрес, привязанный IP, текущее место нахождения (комутатор/порт) и история перемещений. |
| `UnfoundMAC`    | MAC, не резолвящиеся в конечную точку (линк за пределами управляемой области). |
| `EmptySVIs`     | Пустые SVI (VLAN без динамических MAC дольше месяца). |
| `SVIVlanSeen`   | Когда последний раз видели MAC на VLAN и когда VLAN впервые наблюдали. |
| `Topology`      | Снимок CDP-топологии каждого комутатора (hostname, соседи, время скана). Используется для подсчёта оборудования (`-i`). |
| `CollectStats`  | Сводка последнего **успешного** сбора данных (один ключ `latest`). Используется для `-s`. Сводка перезаписывается целиком только если запуск отсканировал >0 комутаторов; при 0 комутаторов (напр. cron без env) сохраняются старые числа и дата успешного скана, обновляется лишь `last_scan_time` — так видно, что сбор запускался, но ничего не собрал. Содержит `scan_time` (последний успешный скан), `last_scan_time` (последний запуск сбора), а также даты подсчёта пустых SVI. |

## Структура исходного кода

Назначение файлов, чтобы при доработках сразу понимать, где что лежит.

### Корневой пакет (`package main`)

| файл | отвечает за |
|------|--------------|
| `main.go` | Точка входа и CLI (kong): аргумент `<search>` и флаги, `main()`. Поиск по MAC/IP: `searchMacOrIp`, `searchByMAC`, `searchByIP`, `formatMacResult`. Нормализация и форматирование ключей: `macToKey`, `normalizeMAC`, `normalizeIP`, `macToCisco`, `formatMAC`, `macCandidateKeys`. Чтение записей БД: `loadMacRecord`, `loadUnfoundMAC`, `loadSVIVlanSeen` и их write-версии (`saveUnfoundMAC`, `saveEmptySVI`, `saveSVIVlanSeen`). Парсинг CDP для топологии: `parseCDPNeighbors`. Вспогательные: `vlanSet`, `portIsLink`, `buildArpIpIndex`, `resolveArpIP`, `ts`, `debugf`. |
| `config.go` | Загрузка конфига программы: структура `configData` (`startsw`, `db`) и `loadConfig`. |
| `collectdataandsave.go` | Ядро сбора: `collectFromSwitch` (SSH-запросы к устройству), BFS-обход сети, классификация линк-MAC (`linkMACReason`). Сводка сбора: `CollectStats`, `toSviSummaryList`, `saveCollectStats`, `loadCollectStats`, `formatCollectStats`, `showLastStats`, `showEmptySVIsBySwitch`, `sviVlanLabel`. |
| `topology.go` | Бакет `Topology`: `TopologySwitch`, `buildTopology`, `saveTopologySwitch(es)`, `reconcileTopology` (учёт пропущенных запусков). Инвентаризация: `countSwitches` (ключ `-i`). Метки видимости MAC по VLAN: `applySVISeenUpdates`, `sviIsEmptyConfirmed`. |

### Подпакет резолвинга линк-портов (`nxthst/`)

Превращает линк-порт одного комутатора в имя соседнего хоста (используется `linkMACReason` в `collectdataandsave.go`).

| файл | отвечает за |
|------|--------------|
| `nxthst/FindNextPortbyMac.go` | Точка входа: `FindNextPortbyMac` — по локальному порту и CDP/Port-Channel определяет удалённый хост. |
| `nxthst/parsecdp.go` | Парсинг `sh cdp entry * | i Device|Interface` (`parsecdp`). |
| `nxthst/parsepch.go` | Парсинг Port-Channel / etherchannel `sh etherchannel detail \| i Group:\|Port:` (`parseprtch`). |
| `nxthst/ConvertLongIfaceName.go` | Нормализация имён интерфейсов (`TenGigabitEthernet2/3/4` → `Ten2/3/4`, `Port-channel14` → `Po14`). |

### Тесты

`cdp_test.go`, `arp_test.go`, `mackey_test.go`, `portlink_test.go`,
`topology_test.go`, `unfoundip_test.go`, `nxthst_integration_test.go` и
`nxthst/parse_robust_test.go`.

Запуск тестов: `go test ./...`.
