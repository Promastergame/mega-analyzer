package report

import "strings"

// Language selects renderer-owned copy. Evidence, paths and identifiers are passed through verbatim.
type Language string

func (lang Language) code() string {
	if lang == "ru" {
		return "ru"
	}
	return "en"
}

func (lang Language) pick(en, ru string) string {
	if lang == "ru" {
		return ru
	}
	return en
}

func (r *HTMLReporter) ui(en string) string { return r.mdOpts.Language.text(en) }

func (lang Language) text(en string) string {
	if lang == "ru" {
		if ru, ok := russianUI[en]; ok {
			return ru
		}
	}
	return en
}

// Translate display values only. Identifiers in evidence, filters and exports
// keep the spelling used by the scanner.
var reportLabels = map[string]string{
	"Lockscreen gesture retry / biometric lockout attempt":                                                                  "Повторные жесты на экране блокировки / попытка заблокировать биометрию",
	"The outer JSON was recovered and scanned; nested ENC values remain encrypted because no supported decoder was proven.": "Внешний JSON восстановлен и проверен; вложенные значения ENC остались зашифрованными, поскольку подходящий декодер не подтверждён.",
	"The envelope was recognized, but the metadata XOR did not produce valid JSON. No additional payload type is inferred.": "Контейнер распознан, но XOR по метаданным не дал корректный JSON. Тип содержимого не установлен.",
	"The envelope has no metadata mapping. Its contents remain unknown.":                                                    "Для контейнера нет записи в карте метаданных. Его содержимое неизвестно.",
	"candidate": "Требует проверки", "observation": "Наблюдение",

	"Reflective invocation of a class from a disguised DEX":                                                                                         "Вызов метода класса из DEX, скрытого в медиафайлах",
	"Reflective invocation of a dynamically loaded class":                                                                                           "Вызов метода динамически загруженного класса",
	"The application loads a class defined in a DEX reconstructed from media fragments and invokes a method on an instance of that class.":          "Приложение загружает класс из DEX, восстановленного из медиафрагментов, и вызывает метод у экземпляра этого класса.",
	"The DEX loader resolves a literal class. The application obtains a method from that class and invokes it on an instance of the same class.":    "Загрузчик DEX находит класс по имени, указанному в коде. Приложение получает метод этого класса и передаёт ему созданный экземпляр.",
	"Payload origin, intent and runtime execution require independent evidence.":                                                                    "Происхождение и назначение модуля, а также его запуск требуют отдельной проверки.",
	"The code shows a dropper-like loading sequence. Successful execution, payload behavior and attribution to a malware family remain unverified.": "В коде найдена последовательность загрузки, характерная для дроппера. Для установления семейства, факта запуска и действий модуля нужны дополнительные данные.",
	"Method resolved on the loaded class":                         "Поиск метода в загруженном классе",
	"The recovered DEX finding scores this invocation.":           "Этот вызов учтён в оценке находки по восстановленному DEX.",
	"Scored with the recovered DEX at this load site":             "Вызов учтён в находке по восстановленному DEX",
	"Resolved method invoked on the instance of the loaded class": "Вызов найденного метода у экземпляра загруженного класса",
	"Literal class name passed to DexClassLoader.loadClass":       "Имя класса, переданное в DexClassLoader.loadClass",
	"Class.newInstance uses the result of loadClass":              "Результат loadClass передан в Class.newInstance",
	"Class definition in the verified DEX":                        "Определение класса в проверенном DEX",
	"Media fragments and SHA-256 of the reconstructed DEX":        "Медиафрагменты и SHA-256 восстановленного DEX",
	"Dropper indicators: disguised DEX and class instantiation":   "Признаки дроппера: скрытый DEX и создание экземпляра класса",
	"Manifest component in recovered DEX":                         "Компонент манифеста во вложенном DEX",
	"Malware & Threats":                                           "Вредоносный код", "Piracy & Warez": "Признаки пиратства",
	"Crack-Points": "Проверки лицензии", "Security & Protection": "Безопасность и защита",
	"Billing & Purchases": "Платежи и покупки", "Privacy & Leaks": "Конфиденциальность",
	"file": "Файл", "target": "Объект проверки", "correlation": "Связь", "hotspot": "Файл для проверки",
	"natural numeric-order shard concatenation; ZIP entry checksum and executable image independently validated": "Фрагменты объединены по номерам. Проверены контрольная сумма записи ZIP и формат модуля.",
	"The selected profile disables embedded code recovery.":                                                      "В этом профиле восстановление кода отключено.",
	"Recovery reached its configured resource limit.":                                                            "Достигнут лимит ресурсов.",
	"Recovery stopped before completion.":                                                                        "Восстановление прервано.",
	"A matching APK signing certificate key was not available.":                                                  "Не найден подходящий ключ сертификата подписи APK.",
	"The key factory could not be evaluated with concrete inputs.":                                               "Не удалось вычислить ключ по доступным данным.",
	"The embedded payload did not pass format or checksum validation.":                                           "Ошибка при проверке формата или контрольной суммы.",
	"This source could not be fully recovered or scanned. Details are in the JSON export (-json-export=full).":   "Источник удалось проверить лишь частично. Подробности в JSON-выгрузке (-json-export=full).",
	"REVIEW": "Нужна ручная проверка", "UNKNOWN": "Недостаточно данных",
	"INCONCLUSIVE": "Проверка не завершена", "CRITICAL": "Критический риск", "HIGH": "Высокий риск",
	"MEDIUM": "Средний риск", "LOW": "Низкий риск", "NONE": "Явных рисков не выявлено",
	"INFO":  "Наблюдение",
	"quick": "быстрый", "balanced": "сбалансированный", "deep": "углублённый", "paranoid": "максимальный",
	"Security": "Безопасность", "Network": "Сеть", "Device & App Inventory": "Устройство и приложения",
	"Runtime Code Loading": "Загрузка кода", "Manifest": "Манифест", "Technical": "Технические признаки",
	"Resources": "Ресурсы", "Device identifier API references": "Доступ к идентификаторам устройства",
	"Digest algorithm observation": "Алгоритмы хеширования", "Exported Component": "Экспортируемые компоненты",
	"Manifest Info": "Параметры манифеста", "Manifest Permission": "Разрешения Android",
	"Manifest capability declarations": "Возможности из манифеста", "Media Anomaly": "Аномалии медиафайлов",
	"Network API references": "Сетевые вызовы", "PendingIntent API observation": "Вызовы PendingIntent",
	"Runtime code loading": "Загрузка кода", "System-like internal namespace": "Имена, похожие на системные",
	"Security-related operations and configuration": "Настройки безопасности и операции с защищёнными данными",
	"heuristic": "эвристика", "needs_review": "нужна проверка", "confirmed": "подтверждено",
	"Application label": "Название приложения", "Dangerous permission declaration": "Запрос опасного разрешения",
	"Declared permission": "Объявление разрешения", "Device identifier and HTTP POST candidate": "Идентификатор устройства и вызов HTTP POST",
	"Embedded content indicator": "Признак вложенных данных", "Exported component declaration": "Экспортируемый компонент",
	"Installed package enumeration APIs":   "Запрос списка установленных приложений",
	"Loader target inside media fragments": "Класс загрузчика в медиафрагментах", "Manifest package name": "Имя пакета",
	"Manifest permission profile": "Набор разрешений приложения", "Min SDK version": "Минимальная версия Android SDK",
	"Normal permission declaration": "Запрос обычного разрешения", "Runtime code loading API observation": "Вызов API загрузки кода",
	"Download callback and DEX loader candidate":                  "Загрузка файла и вызов DEX-загрузчика",
	"Runtime payload class loading and reflective invocation":     "Загрузка класса и вызов через рефлексию",
	"Runtime payload loading with network capability":             "Загрузка кода и сетевые вызовы",
	"SMS and boot receiver declarations":                          "Обработчики SMS и загрузки устройства",
	"System-like component namespaces differ from application ID": "Компоненты с именами системных пакетов",
	"Target SDK version":                                          "Целевая версия Android SDK", "Version code": "Код версии", "Version name": "Название версии",
	"Capability observations guide file review; they do not establish a vulnerability or malware execution. Raw reference counts do not set this priority.": "Файл включён по найденным возможностям приложения. Подтверждённых уязвимостей или запуска вредоносного кода по этим признакам нет.",
	"Capability or protection observation; no behavior is established by its score":                                                                         "Наблюдение описывает возможности приложения или его защиту. Данных о выполнении нет.",
	"abstain": "без вывода", "prediction": "прогноз", "unconfirmed": "не подтверждено",
	"static evidence": "статический анализ", "context": "для справки", "review": "проверка", "manual": "ручная проверка",
	"needs_context": "нужна проверка", "complete": "завершено", "easy": "низкая сложность",
	"Review Order": "Порядок проверки", "Recommended analysis sequence": "Последовательность проверки кода приложения",
	"Security checks (signature, root, tamper)": "Проверки подписи, root-доступа и целостности",
	"License verification":                      "Проверка лицензии", "Purchase verification": "Проверка покупок",
	"Subscription checks": "Проверка подписки", "Premium/Pro flags": "Признаки платных функций",
	"Trial/expiry checks": "Пробный период и сроки действия", "Ad logic and monetization": "Реклама и монетизация",
}

func (lang Language) reportLabel(value string) string {
	if lang != "ru" {
		return value
	}
	if label, ok := reportLabels[value]; ok {
		return label
	}
	return value
}

var reportLimitText = strings.NewReplacer(
	"embedded code could not be fully recovered or scanned; the visible shell does not establish application safety", "Часть вложенного кода осталась непроверенной",
	"data-flow slicing hit its analysis budget; paths were truncated, so the retained evidence is incomplete", "Проверка потоков данных достигла лимита и охватила только часть путей",
	"data-flow analysis was cancelled before coverage was complete", "Проверка потоков данных была прервана",
	"data-flow time budget expired during indexing, before path tracing began", "Лимит времени исчерпан при индексации, до проверки путей данных",
	"data-flow time budget expired during scheduling, before path tracing began", "Лимит времени исчерпан при выборе очереди, до проверки путей данных",
	"data-flow analysis reached a limit before covering all candidate paths", "Проверка потоков данных достигла лимита до проверки всех возможных путей",
	"file coverage limit reached; parts of the archive were not analyzed", "Достигнут предел числа файлов для проверки",
	"some archive entries were skipped or could not be analyzed", "Часть файлов архива пропущена или недоступна для анализа",
	"analysis timed out before completing all requested stages", "Истекло время проверки",
	"analysis was cancelled before completing all requested stages", "Проверка прервана",
	"analysis pipeline stopped after an internal error", "Проверку прервала внутренняя ошибка",
	"analysis was marked incomplete; inspect the run limitations", "Часть этапов проверки не завершилась",
	"; ", ". ",
)

func (lang Language) reportLimits(value string) string {
	if lang != "ru" {
		return value
	}
	return reportLimitText.Replace(value)
}

func (lang Language) findingSeverityLabel(value string) string {
	if lang != "ru" {
		return value
	}
	switch strings.ToLower(value) {
	case "info":
		return "Сведения"
	case "low":
		return "Низкий"
	case "medium":
		return "Средний"
	case "high":
		return "Высокий"
	case "critical":
		return "Критический"
	default:
		return value
	}
}
