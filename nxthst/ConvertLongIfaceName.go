package nxthst

import (
	"regexp"
	"strings"
)

// Компилируем паттерны один раз — функция вызывается очень часто.
var (
	rePortChannel = regexp.MustCompile(`^(Po)rt-channel(\d+)`)
	reTwe         = regexp.MustCompile(`^(\S{3})\D+(\d\S+)`)
	reShort       = regexp.MustCompile(`^(\S{2})\D+(\d\S+)`)
)

// ConvertLongIfaceName - Convert long iface name to simple
//
// Канонический вид — первые 2 символа имени + номер порта:
//
//	TenGigabitEthernet2/3/4  --> Te2/3/4
//	TwentyFiveGigE1/0/16     --> Twe1/0/16
//	GigabitEthernet1/0/9     --> Gi1/0/9
//	FiftyGigE1/0/63          --> Fi1/0/63
//	Port-channel14           --> Po14
//
// Исключение — TwentyFiveGigE* → «Twe…» (3 символа): краткая форма на
// устройствах именно «Twe…» (вывод etherchannel detail), а reShort дал бы
// «Te…», поэтому для префикса «Twe» (имена TwentyFiveGigE начинаются с него)
// используется отдельная ветвь reTwe.
//
// Короткие Cisco-аббревиатуры из вывода etherchannel/mac-таблиц обычно
// сходятся с каноническим видом автоматически: «Fif1/0/1» → «Fi1/0/1»
// (reShort сматчит «Fi» + «f»), а «Te1/2/0/15», «Twe1/0/1», «Gi1/0/9»
// не матчатся (после префикса сразу цифра) и возвращаются без изменений —
// ровно как их длинные формы.
//
// TODO: если встретится платформа, где аббревиатура не сходится с
// каноническим видом (например, «Tw…» для TwentyFiveGigE), добавить
// явную ветвь по образцу Twe.
func ConvertLongIfaceName(ifacename string) string {

	var re *regexp.Regexp
	switch {
	case strings.HasPrefix(ifacename, "Port-channel"):
		re = rePortChannel
	case strings.HasPrefix(ifacename, "Twe"): // Срабатывает на TwentyFiveGigE* (Cisco 9500): "Twe" + ntyFiveGigE + номер порта.
		re = reTwe
	default:
		re = reShort
	}

	// Выполняем парсинг
	res := re.FindStringSubmatch(ifacename)
	// Если успешен - то его и возвращяем
	if len(res) > 0 {
		return res[1] + res[2]
	}

	// Иначе возвращаем без изменений
	return ifacename
}
