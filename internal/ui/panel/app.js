"use strict";

// Kirins;Gate panel. Talks to the local Kirins;Gate over /api; every value from it is
// escaped before it goes into the page (custom app names come from config.yaml).

const L = {
  ru: {
    overview: "Обзор", apps: "Приложения", allow: "Разрешено", networks: "Сети", stats: "Статистика",
    history: "История", settings: "Настройки", about: "О программе", leaks: "Проверка",
    lead_leaks: "Глубокая проверка: каждый сервис по отдельности, IPv6, DNS и программы, которые не смотрят на системный прокси. Занимает несколько секунд.",
    lk_run: "Проверить на утечки", lk_again: "Проверить ещё раз", lk_running: "Проверяю… несколько секунд", lk_at: "Проверено в",
    lk_ok: "Всё чисто", lk_warn: "Есть на что посмотреть", lk_bad: "Найдена утечка",
    lk_v4: "Внешний IP", lk_v4_ok: "Все сервисы видят один адрес, и он разрешён.", lk_v4_split: "Сервисы видят разные адреса - часть трафика идёт мимо VPN.",
    lk_v4_notallowed: "Адрес не разрешён: защищаемые программы будут на паузе.", lk_v4_none: "Ни один сервис не ответил - нет интернета?",
    lk_direct: "Программы без прокси", lk_direct_none: "Системный прокси не задан - все программы идут одним путём.",
    lk_direct_ok: "Через прокси и напрямую - один адрес: VPN заворачивает весь трафик.",
    lk_direct_bad: "Программы, которые не смотрят на системный прокси (терминал, Claude Code, git, многие CLI), выходят с другого адреса. Включите в VPN-клиенте режим TUN («весь трафик»).",
    lk_direct_warn: "Без прокси трафик идёт с другого адреса, но он тоже разрешён.",
    lk_v6: "IPv6", lk_v6_off: "Проверка IPv6 выключена в настройках.", lk_v6_none: "IPv6 нет - утечки через него быть не может.",
    lk_v6_ok: "IPv6 идёт через разрешённый адрес.", lk_v6_bad: "По IPv6 программы выходят мимо VPN. Выключите IPv6 в системе или включите его поддержку в VPN.",
    lk_dns: "DNS", lk_dns_none: "Не удалось определить DNS-сервер.", lk_dns_ok: "DNS-сервер в той же стране, что и IP.",
    lk_dns_warn: "Запросы к сайтам идут через DNS в другой стране - скорее всего, у провайдера. Включите в VPN «DNS через туннель».",
    lk_web: "Браузер", lk_web_d: "Утечку через WebRTC проверяет расширение Kirins;Gate для браузера.",
    lk_services: "Ответы сервисов", lk_noans: "нет ответа",
    lead_overview: "Что сейчас с сетью и защищёнными приложениями",
    lead_apps: "Kirins;Gate замораживает выбранные программы, когда сеть или IP не те. У каждой могут быть свои правила.",
    lead_allow: "Где приложениям можно работать. Подходит хоть что-то одно - значит можно.",
    lead_networks: "В доверенных сетях (дом, офис) приложения работают без проверки IP. Сеть узнаётся по её роутеру.",
    lead_stats: "Сколько раз Kirins;Gate вмешивался за последние 14 дней",
    lead_history: "Последние события",
    lead_settings: "Изменения сохраняются сразу",
    ip: "Внешний IP", ipv6: "IPv6", dns: "DNS", network: "Сеть", none: "нет", offline: "нет интернета", checking: "проверяю…",
    ipv6_none: "IPv6 нет или он выключен", dns_ok: "утечки нет", dns_leak: "идёт мимо VPN",
    h_ok: "Защита включена", h_frozen: "Приложения заморожены", h_blocked: "Приложения закрыты", h_starting: "Проверяю IP…", close_in: "закрою через",
    no_apps: "Защищаемые приложения не запущены", dns_unknown: "не удалось определить",
    trusted_net: "Доверенная сеть", usual_net: "Обычная сеть", unknown_net: "Роутер не виден",
    trust: "Доверять этой сети", allow_ip: "Разрешить этот IP", allow_country: "Разрешить страну", check: "Проверить",
    pause: "Пауза", pause15: "15 минут", pause60: "1 час", pauseF: "До перезапуска", unpause: "Снять паузу",
    others: "Другие сервисы видят", running: "запущено", not_running: "не запущено", frozen: "заморожено", blocked: "закрыто", ok: "работает",
    own_rules: "Свои правила", shared_rules: "Общие правила", rule_hint: "Где можно работать именно этому приложению. Пусто - значит общие правила со страницы «Разрешено».",
    remove_rule: "Вернуть общие правила", cli_tools: "CLI-инструменты", cli_hint: "Терминальные AI-агенты и утилиты разработчика. CLI-утилиты часто обходят системный прокси, поэтому надёжнее использовать их с TUN-режимом VPN.", browsers: "Браузеры", browsers_hint: "Для ИИ в браузере. Браузер замирает целиком, со всеми вкладками, поэтому удобнее открывать ИИ в отдельном браузере и защищать только его.", browsers_safari: " Safari защитить нельзя: его вкладки работают в общих системных процессах macOS.", custom: "Свои приложения", add_custom: "Добавить", custom_name: "Название", custom_match: "Имя файла или часть пути, через запятую",
    remove: "Удалить", ips: "IP и подсети", countries: "Страны", add: "Добавить", ip_ph: "64.137.54.87 или 64.137.54.0/24",
    country_ph: "Начните вводить страну", no_ips: "Нет разрешённых IP", no_countries: "Нет разрешённых стран",
    current_net: "Текущая сеть", router: "Роутер", net_name: "Название, например «Дом»", no_trusted: "Доверенных сетей пока нет",
    here: "вы здесь", rename: "Переименовать",
    s_saves: "раз VPN вернулся вовремя", s_freezes: "заморозок", s_blocks: "раз закрыл приложения", s_time: "в заморозке всего",
    legend_saves: "вернулся вовремя", legend_blocks: "закрыто", legend_other: "заморожено", trusted_list: "Доверенные сети", session: "С запуска Kirins;Gate",
    g_protect: "Защита", g_dns: "Защита DNS и калибровка", g_iface: "Интерфейс", g_system: "Система", g_files: "Файлы и помощь",
    o_freeze: "Замораживать при смене сети", o_freeze_d: "Пока Kirins;Gate проверяет IP, обычно доля секунды",
    o_offline: "Замораживать без интернета", o_offline_d: "Когда интернет пропал целиком",
    o_ipv6: "Проверять IPv6", o_ipv6_d: "Ловит VPN, которые заворачивают только IPv4",
    o_dns: "Режим проверки DNS", o_dns_d: "Гибрид ловит утечку на домашний/опасный DNS без ложных срабатываний на Anycast",
    dns_off: "Выкл", dns_warn: "Гибрид: предупреждать", dns_block: "Гибрид: блокировать", dns_strict: "Строгий (страна DNS = VPN)",
    o_home_cc: "Домашняя страна", o_home_cc_d: "Автоопределяется без VPN или калибровкой (2-буквенный код ISO, например RU)",
    home_cc_ph: "Авто", save: "Сохранить", clear: "Очистить", reset_defaults: "Сбросить по умолчанию",
    o_dns_blocked: "Опасные страны DNS", o_dns_blocked_d: "Коды стран через запятую — считаются утечкой в гибридных режимах, если не разрешены",
    dns_cur: "Текущий DNS",
    calib_t: "Калибровка без VPN",
    calib_s1: "Выключите VPN на пару секунд (защищаемые приложения останутся на паузе).",
    calib_s2: "Нажмите «Запустить калибровку» — программа сама определит домашнюю страну и прямой DNS и сохранит настройки.",
    calib_s3: "Включите VPN обратно.",
    calib_btn: "Запустить калибровку", calib_running: "Калибрую…",
    calib_ok: "Калибровка завершена", calib_home: "Домашняя страна", calib_dns: "Прямой DNS", calib_mode: "Режим",
    calib_v6: "Обнаружен IPv6 — убедитесь, что он не утекает при включённом VPN.",
    calib_vpn: "Похоже, VPN ещё включён", calib_vpn_hint: "Выключите VPN на пару секунд и нажмите «Запустить калибровку» ещё раз.",
    calib_no_net: "Нет интернета или сервисы определения IP не ответили.",
    calib_geo_fail: "IP получен, но не удалось определить страну. Попробуйте ещё раз.",
    o_grace: "Ждать разрешённый IP", o_grace_d: "Потом приложения закрываются", o_close: "Ждать закрытия", o_close_d: "Потом закрыть принудительно",
    o_interval: "Сверять IP раз в", o_interval_d: "Когда всё в порядке", o_agree: "Сервисов должны совпасть", o_agree_d: "Чтобы поверить IP",
    o_menubar: "Рядом со значком", mb_ip: "Страна и IP", mb_country: "Только страна", mb_icon: "Ничего",
    o_lang: "Язык", lang_auto: "Как в системе", o_notify: "Уведомления",
    o_autostart: "Запускать при входе в систему", o_update: "Проверять обновления", o_update_d: "Несколько раз в день, ставятся только по клику",
    o_close_apps: "Закрывать программы после ожидания", o_close_apps_d: "Если выключить — программы останутся на паузе до возврата VPN",
    o_sleep: "Замораживать перед сном", o_sleep_d: "Защита от утечек при пробуждении до подъёма VPN",
    o_flush_dns: "Сбрасывать DNS-кэш при смене сети", o_flush_dns_d: "Чтобы программы не использовали адреса из кэша провайдера",
    o_ai_routes: "Проверять маршруты до ИИ-сервисов", o_ai_routes_d: "Ловит утечки при раздельной маршрутизации (split-routing)",
    o_tz: "Проверять часовой пояс", o_tz_d: "Предупреждать, если часовой пояс системы не совпадает со страной IP",
    o_theme: "Тема оформления", th_sys: "Системная", th_light: "Светлая", th_dark: "Тёмная",
    o_autoupd: "Автообновление в простое", o_autoupd_d: "Устанавливает подписанный релиз, когда нет активных защищаемых программ",
    o_remote: "Удалённый пульт в Telegram", o_remote_d: "Отправлять статус (без IP) на ваш сервер и принимать кнопки из бота",
    o_repwatch: "Проверять репутацию IP", o_repwatch_d: "Сверка через ваш сервер (Tor, VPN/Datacenter, Spamhaus)",
    close_now: "Закрыть сейчас", tz_ok: "совпадает со страной IP", tz_warn: "не совпадает со страной IP",
    profiles: "Профили правил", prof_default: "Общие правила", prof_save: "Сохранить текущие как профиль", prof_ph: "Название профиля (напр. Работа)",
    g_infra: "Своя инфраструктура (Self-Hosting)", infra_hint: "Укажите свой домен (желательно не .ru) и любые удобные имена поддоменов. Оставьте пустым для полностью локальной работы.",
    infra_save: "Сохранить инфраструктуру", infra_domain: "Базовый домен", infra_cloud: "Явный Cloud API URL (опц.)",
    infra_update: "Явный Update JSON URL (опц.)", infra_pubkey: "Ed25519 публичный ключ (base64)", infra_dns: "Явный DNS whoami хост (опц.)",
    tg_need_infra: "Сначала укажите свой домен или Cloud API URL в разделе «Своя инфраструктура» выше.",
    sync_push: "Сохранить профиль в облако", sync_pull: "Загрузить профиль из облака",
    rep_title: "Репутация IP", rep_check: "Проверить репутацию IP", speed_title: "Скорость до ИИ-сервисов",
    lk_ai: "Маршруты до ИИ-сервисов", lk_tz: "Часовой пояс",
    tg_t: "Уведомления и пульт в Telegram", tg_d: "Ваш Telegram-бот напишет при обрыве VPN с кнопками управления. Адреса в сообщения не попадают, только страна.", tg_on: "Подключено к вашему Telegram-боту.", tg_wait: "Откройте Telegram и нажмите «Старт» в вашем боте…", tg_link: "Подключить", tg_again: "Открыть ещё раз", tg_test: "Проверить", tg_off: "Отключить",
    o_ping: "Учитывать меня в счётчике пользователей", o_ping_d: "Раз в день - только версия и система. Без IP и без номера установки", on: "Да", off: "Нет",
    open_config: "Открыть config.yaml", open_log: "Открыть журнал", report: "Сообщить о проблеме", sec: "с",
    update_avail: "Доступна версия", update_btn: "Обновить", saved: "Сохранено", whats_new: "Что нового в", all_changes: "Все версии", about_text: "Kill switch для приложений: замораживает выбранные программы, когда отваливается VPN или меняется IP. Открытый код, ничего не отправляет без вашего согласия.",
    made: "Сделано в Kirins;Gate", github: "Kirins;Gate на GitHub", license: "Лицензия GPL-3.0", telegram: "Написать в Telegram",
    history_empty: "Пока ничего не случилось", paused_until: "Пауза до", paused_forever: "Пауза до перезапуска",
  },
  en: {
    overview: "Overview", apps: "Apps", allow: "Allowed", networks: "Networks", stats: "Statistics",
    history: "History", settings: "Settings", about: "About", leaks: "Leak check",
    lead_leaks: "A deep check: every service on its own, IPv6, DNS, and programs that ignore the system proxy. Takes a few seconds.",
    lk_run: "Check for leaks", lk_again: "Check again", lk_running: "Checking… a few seconds", lk_at: "Checked at",
    lk_ok: "All clean", lk_warn: "Worth a look", lk_bad: "A leak found",
    lk_v4: "Public IP", lk_v4_ok: "All services see one address, and it is allowed.", lk_v4_split: "Services see different addresses - some traffic bypasses the VPN.",
    lk_v4_notallowed: "The address isn't allowed: protected apps will be paused.", lk_v4_none: "No service answered - no internet?",
    lk_direct: "Programs without the proxy", lk_direct_none: "No system proxy - all programs take the same way.",
    lk_direct_ok: "With and without the proxy - the same address: the VPN carries all traffic.",
    lk_direct_bad: "Programs that ignore the system proxy (terminal, Claude Code, git, most CLIs) go out from another address. Turn on TUN (\"all traffic\") mode in the VPN client.",
    lk_direct_warn: "Without the proxy traffic leaves from another address, but it is allowed too.",
    lk_v6: "IPv6", lk_v6_off: "IPv6 checking is off in the settings.", lk_v6_none: "No IPv6 - nothing can leak through it.",
    lk_v6_ok: "IPv6 goes through an allowed address.", lk_v6_bad: "Over IPv6 programs bypass the VPN. Turn IPv6 off in the system or enable it in the VPN.",
    lk_dns: "DNS", lk_dns_none: "Couldn't tell the DNS server.", lk_dns_ok: "The DNS server is in the same country as the IP.",
    lk_dns_warn: "Site lookups go through DNS in another country - probably your ISP's. Turn on \"DNS through the tunnel\" in the VPN.",
    lk_web: "Browser", lk_web_d: "The Kirins;Gate browser extension checks for WebRTC leaks.",
    lk_services: "Service answers", lk_noans: "no answer",
    lead_overview: "Your network and protected apps right now",
    lead_apps: "Kirins;Gate freezes the chosen apps when the network or IP isn't right. Each one can have its own rules.",
    lead_allow: "Where apps may run. Matching any one entry is enough.",
    lead_networks: "On trusted networks (home, office) apps run without the IP check. A network is recognised by its router.",
    lead_stats: "How often Kirins;Gate stepped in over the last 14 days",
    lead_history: "Recent events",
    lead_settings: "Changes are saved right away",
    ip: "Public IP", ipv6: "IPv6", dns: "DNS", network: "Network", none: "none", offline: "no internet", checking: "checking…",
    ipv6_none: "No IPv6, or it's off", dns_ok: "no leak", dns_leak: "bypasses the VPN",
    h_ok: "Protection is on", h_frozen: "Apps are frozen", h_blocked: "Apps are closed", h_starting: "Checking IP…", close_in: "closing in",
    no_apps: "No protected apps are running", dns_unknown: "couldn't tell",
    trusted_net: "Trusted network", usual_net: "Regular network", unknown_net: "Router not visible",
    trust: "Trust this network", allow_ip: "Allow this IP", allow_country: "Allow country", check: "Check",
    pause: "Pause", pause15: "15 minutes", pause60: "1 hour", pauseF: "Until restart", unpause: "Resume",
    others: "Other services see", running: "running", not_running: "not running", frozen: "frozen", blocked: "closed", ok: "running",
    own_rules: "Own rules", shared_rules: "Shared rules", rule_hint: "Where this app may run. Empty means the shared rules from the Allowed page.",
    remove_rule: "Use shared rules", cli_tools: "CLI tools", cli_hint: "Terminal AI agents and developer CLIs. CLI tools often bypass the system proxy, so they work most reliably with TUN mode enabled in your VPN.", browsers: "Browsers", browsers_hint: "For AI on the web. A browser freezes whole, with every tab, so it is easier to use a separate browser for AI and protect only that one.", browsers_safari: " Safari can't be protected: its tabs run in shared macOS system processes.", custom: "Your apps", add_custom: "Add", custom_name: "Name", custom_match: "File name or part of the path, comma-separated",
    remove: "Remove", ips: "IPs and subnets", countries: "Countries", add: "Add", ip_ph: "64.137.54.87 or 64.137.54.0/24",
    country_ph: "Start typing a country", no_ips: "No allowed IPs", no_countries: "No allowed countries",
    current_net: "Current network", router: "Router", net_name: "Name, e.g. \"Home\"", no_trusted: "No trusted networks yet",
    here: "you're here", rename: "Rename",
    s_saves: "times the VPN came back in time", s_freezes: "freezes", s_blocks: "times apps were closed", s_time: "spent frozen",
    legend_saves: "back in time", legend_blocks: "closed", legend_other: "frozen", trusted_list: "Trusted networks", session: "Since Kirins;Gate started",
    g_protect: "Protection", g_dns: "DNS Protection & Calibration", g_iface: "Interface", g_system: "System", g_files: "Files and help",
    o_freeze: "Freeze on network change", o_freeze_d: "While Kirins;Gate checks the IP, usually a split second",
    o_offline: "Freeze when offline", o_offline_d: "When the internet is gone entirely",
    o_ipv6: "Check IPv6", o_ipv6_d: "Catches VPNs that tunnel IPv4 only",
    o_dns: "DNS leak check mode", o_dns_d: "Hybrid catches home/high-risk DNS leaks without false alarms on Anycast resolvers",
    dns_off: "Off", dns_warn: "Hybrid: warn", dns_block: "Hybrid: block", dns_strict: "Strict (DNS country = VPN)",
    o_home_cc: "Home country", o_home_cc_d: "Auto-detected without VPN or via calibration (2-letter ISO code, e.g. RU)",
    home_cc_ph: "Auto", save: "Save", clear: "Clear", reset_defaults: "Reset defaults",
    o_dns_blocked: "Blocked DNS countries", o_dns_blocked_d: "Comma-separated country codes treated as leaks in hybrid modes unless allowed",
    dns_cur: "Current DNS",
    calib_t: "Calibrate without VPN",
    calib_s1: "Turn off your VPN for a few seconds (protected apps stay paused).",
    calib_s2: "Click «Run calibration» — Kirins;Gate detects your home country and direct DNS and saves them.",
    calib_s3: "Turn your VPN back on.",
    calib_btn: "Run calibration", calib_running: "Calibrating…",
    calib_ok: "Calibration complete", calib_home: "Home country", calib_dns: "Direct DNS", calib_mode: "Mode",
    calib_v6: "Public IPv6 detected — make sure IPv6 is not leaking when VPN is on.",
    calib_vpn: "VPN still appears to be on", calib_vpn_hint: "Turn off your VPN for a few seconds and click «Run calibration» again.",
    calib_no_net: "No internet connection or IP services unreachable.",
    calib_geo_fail: "Got public IP, but could not determine country. Please try again.",
    o_grace: "Wait for an allowed IP", o_grace_d: "Then the apps are closed", o_close: "Wait for apps to quit", o_close_d: "Then force them",
    o_interval: "Check the IP every", o_interval_d: "While all is well", o_agree: "Services must agree", o_agree_d: "To trust an IP",
    o_menubar: "Next to the icon", mb_ip: "Country and IP", mb_country: "Country only", mb_icon: "Nothing",
    o_lang: "Language", lang_auto: "System", o_notify: "Notifications",
    o_autostart: "Start at login", o_update: "Check for updates", o_update_d: "A few times a day, installed only when you click",
    o_close_apps: "Close apps after grace", o_close_apps_d: "Turn off to keep apps paused indefinitely until VPN returns",
    o_sleep: "Freeze before sleep", o_sleep_d: "Prevents leaks on wake before VPN reconnects",
    o_flush_dns: "Flush DNS cache on network change", o_flush_dns_d: "Clears stale ISP DNS entries after VPN switch",
    o_ai_routes: "Check AI service routes", o_ai_routes_d: "Detects split-routing leaks to Claude/ChatGPT/etc.",
    o_tz: "Check timezone match", o_tz_d: "Warn when system timezone differs from the IP's country",
    o_theme: "Theme", th_sys: "System", th_light: "Light", th_dark: "Dark",
    o_autoupd: "Auto-update while idle", o_autoupd_d: "Installs signed updates when idle and no protected apps are running",
    o_remote: "Telegram remote control", o_remote_d: "Sync sanitized status (no IP) to your server and accept bot buttons",
    o_repwatch: "IP reputation check", o_repwatch_d: "Check VPN IP against Tor/VPN/Datacenter/Spamhaus on your server",
    close_now: "Close now", tz_ok: "matches IP country", tz_warn: "mismatches IP country",
    profiles: "Rule profiles", prof_default: "Shared rules", prof_save: "Save current as profile", prof_ph: "Profile name (e.g. Work)",
    g_infra: "Self-Hosted Infrastructure", infra_hint: "Set your domain (preferably non-.ru) and custom subdomain labels. Leave empty for 100% local standalone mode.",
    infra_save: "Save infrastructure", infra_domain: "Base domain", infra_cloud: "Explicit Cloud API URL (opt.)",
    infra_update: "Explicit Update JSON URL (opt.)", infra_pubkey: "Ed25519 update public key (base64)", infra_dns: "Explicit DNS whoami host (opt.)",
    tg_need_infra: "Configure your domain or Cloud API URL in Self-Hosted Infrastructure above first.",
    sync_push: "Push profile to cloud", sync_pull: "Pull profile from cloud",
    rep_title: "IP Reputation", rep_check: "Check IP reputation", speed_title: "AI Service Latency",
    lk_ai: "AI Service Routes", lk_tz: "Timezone",
    tg_t: "Telegram alerts & remote", tg_d: "Your self-hosted Telegram bot alerts on VPN drops with quick action buttons. No IP addresses are sent.", tg_on: "Connected to your self-hosted Telegram bot.", tg_wait: "Open Telegram and press Start in your bot…", tg_link: "Connect", tg_again: "Open again", tg_test: "Test", tg_off: "Disconnect",
    o_ping: "Count me among Kirins;Gate's users", o_ping_d: "Once a day - just the version and the OS. No IP, no install id", on: "Yes", off: "No",
    open_config: "Open config.yaml", open_log: "Open log", report: "Report a problem", sec: "s",
    update_avail: "Version available:", update_btn: "Update", saved: "Saved", whats_new: "What's new in", all_changes: "All versions", about_text: "A kill switch for apps: freezes the apps you choose when the VPN drops or your IP changes. Open source, sends nothing without your consent.",
    made: "Made by Kirins;Gate", github: "Kirins;Gate on GitHub", license: "GPL-3.0 license", telegram: "Message on Telegram",
    history_empty: "Nothing has happened yet", paused_until: "Paused until", paused_forever: "Paused until restart",
  },
};

const ICONS = {
  overview: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  apps: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  allow: '<path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
  networks: '<path d="M2 9a15 15 0 0120 0"/><path d="M5.5 12.5a10 10 0 0113 0"/><path d="M9 16a5 5 0 016 0"/><circle cx="12" cy="19.5" r="1"/>',
  stats: '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
  history: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z"/>',
  about: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>',
  leaks: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/><path d="M8.5 11l1.8 1.8 3.2-3.6"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  snow: '<path d="M12 2v20M4.9 7l14.2 10M4.9 17L19.1 7"/>',
  stop: '<path d="M6 6l12 12M18 6L6 18"/>',
  pause: '<path d="M9 5v14M15 5v14"/>',
};
const svg = (name) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[name]}</svg>`;
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const PAGES = ["overview", "apps", "allow", "networks", "leaks", "stats", "history", "settings", "about"];
let S = null; // last state
let page = (location.hash || "#overview").slice(1);
let countries = [];
let openRule = null; // app id whose rule editor is open
let lastJSON = "";
let calibrating = false;
let calibResult = null;
const t = (k) => (L[S?.lang] || L.ru)[k] || L.en[k] || k;

async function api(op, data = {}) {
  const r = await fetch("/api/do", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ op, ...data }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    toast(j.error || r.statusText);
    return false;
  }
  await refresh(true);
  return true;
}

let toastTimer;
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 3500);
}

function country(c) {
  if (!c) return "";
  return S.goos === "windows" ? `${esc(c.name)} (${esc(c.code)})` : `${esc(c.flag)} ${esc(c.name)}`;
}

function fmtDur(sec) {
  sec = Math.round(sec || 0);
  const en = S.lang === "en";
  if (sec < 60) return `${sec} ${t("sec")}`;
  const m = Math.floor(sec / 60), h = Math.floor(m / 60);
  if (!h) return `${m} ${en ? "min" : "мин"}`;
  return `${h} ${en ? "h" : "ч"} ${m % 60} ${en ? "min" : "мин"}`;
}

// ---------- pages ----------

function heroActions() {
  const a = [];
  if (S.paused) return `<button class="btn primary" data-op="unpause">${t("unpause")}</button>`;
  if (S.ip && !S.allowedNow && (S.reason === "ip" || S.reason === "v6")) {
    a.push(`<button class="btn primary" data-op="allow_current_ip">${t("allow_ip")}</button>`);
    if (S.country) a.push(`<button class="btn" data-op="allow_current_country">${t("allow_country")}: ${country(S.country)}</button>`);
  }
  if (S.status === "frozen" && S.apps.some((x) => x.running && x.status === "frozen")) {
    a.push(`<button class="btn danger" data-op="close_now">${t("close_now")}</button>`);
  }
  const profNames = Object.keys(S.ruleProfiles || {}).sort();
  if (profNames.length) {
    a.push(`<select class="btn" id="profSel"><option value="" ${!S.activeProfile ? "selected" : ""}>${t("prof_default")}</option>${profNames.map((n) => `<option value="${esc(n)}" ${S.activeProfile === n ? "selected" : ""}>${esc(n)}</option>`).join("")}</select>`);
  }
  a.push(`<button class="btn" data-op="check_now">${t("check")}</button>`);
  a.push(`<select class="btn" id="pauseSel"><option value="">${t("pause")}…</option><option value="15">${t("pause15")}</option><option value="60">${t("pause60")}</option><option value="0">${t("pauseF")}</option></select>`);
  return a.join("");
}

function heroTitle() {
  if (S.paused) return S.pausedUntil === "forever" ? t("paused_forever") : `${t("paused_until")} ${esc(S.pausedUntil)}`;
  return t("h_" + S.status);
}

// The reason and countdown, then every running app with its own state:
// apps with their own rules can be fine while the rest are frozen.
function heroSub() {
  const lines = [];
  if (!S.paused && (S.status === "frozen" || S.status === "blocked") && S.reasonText) {
    const cd = S.status === "frozen" && S.reason !== "net" && S.settings.close_apps ? ` · ${t("close_in")} ${S.graceLeft} ${t("sec")}` : "";
    lines.push(esc(S.reasonText) + cd);
  }
  const run = S.apps.filter((a) => a.running);
  if (!run.length) lines.push(t("no_apps"));
  else lines.push(run.map((a) => `${esc(a.name)} - ${a.status === "frozen" ? t("frozen") : a.status === "blocked" ? t("blocked") : t("ok")}`).join(" · "));
  return lines.join("<br>");
}

function overview() {
  const icon = { ok: "check", frozen: "snow", starting: "snow", blocked: "stop", paused: "pause" }[S.status];
  const grace = S.settings.grace || 1;
  const bar = S.status === "frozen" && S.reason !== "net" ? `<div class="bar" style="width:${Math.max(0, (S.graceLeft / grace) * 100)}%"></div>` : "";
  const upd = S.update ? `<div class="banner"><b>${t("update_avail")} ${esc(S.update)}</b><span class="grow"></span><button class="btn primary" data-op="install_update">${t("update_btn")}</button></div>` : "";
  const ipV = S.offline ? t("offline") : S.ip ? esc(S.ip) : t("checking");
  const others = S.others && S.others.length ? `<div class="s">${t("others")}: ${S.others.map(esc).join(", ")}</div>` : "";
  const dnsTile = S.dns
    ? `<div class="card tile ${S.dnsLeak ? "warn" : ""}"><div class="k">${t("dns")}</div><div class="v">${esc(S.dns)}</div><div class="s">${country(S.dnsCountry)} · ${S.dnsLeak ? t("dns_leak") : t("dns_ok")}</div></div>`
    : `<div class="card tile"><div class="k">${t("dns")}</div><div class="v">-</div><div class="s">${t("dns_unknown")}</div></div>`;
  const netTile = S.network
    ? `<div class="card tile"><div class="k">${t("network")}</div><div class="v">${esc(S.network)}</div><div class="s">${t("trusted_net")}</div></div>`
    : `<div class="card tile"><div class="k">${t("network")}</div><div class="v">${S.netId ? t("usual_net") : t("unknown_net")}</div>${S.netId ? `<div class="s selectable">${t("router")} ${esc(S.netId)}</div><div class="row"><button class="btn small" data-go="networks">${t("trust")}…</button></div>` : ""}</div>`;
  const tzTile = S.timezone
    ? `<div class="card tile ${S.timezone.mismatch ? "warn" : ""}"><div class="k">${t("lk_tz")}</div><div class="v">${esc(S.timezone.zone || "-")}</div><div class="s">${S.timezone.mismatch ? t("tz_warn") : t("tz_ok")}</div></div>`
    : "";
  const speedBlock = S.speed && S.speed.length
    ? `<h2>${t("speed_title")}</h2><div class="speed-grid">${S.speed.map((p) => `<div class="speed-item ${p.slow ? "slow" : ""}"><div class="k">${esc(p.service)}</div><div class="v" style="font-size:15px">${p.error ? t("lk_noans") : `${p.latency_ms} ms`}</div><div class="s">${p.baseline_ms ? `avg ${p.baseline_ms} ms` : ""}</div></div>`).join("")}</div>`
    : "";
  return `${upd}
  <div class="card hero ${S.status}">
    <div class="orb">${svg(icon)}</div>
    <div class="hero-text"><div class="title">${heroTitle()}</div><div class="sub">${heroSub()}</div></div>
    <div class="actions">${heroActions()}</div>${bar}
  </div>
  <div class="grid">
    <div class="card tile"><div class="k">${t("ip")}</div><div class="v selectable">${ipV}</div><div class="s">${country(S.country)}</div>${others}</div>
    <div class="card tile ${S.reason === "v6" ? "warn" : ""}"><div class="k">${t("ipv6")}</div><div class="v selectable">${S.ip6 ? esc(S.ip6) : "-"}</div><div class="s">${S.ip6 ? country(S.country6) : t("ipv6_none")}</div></div>
    ${dnsTile}
    ${netTile}
    ${tzTile}
  </div>
  ${speedBlock}
  <h2>${t("stats")}</h2>
  ${statsNumbers()}`;
}

function ruleEditor(app) {
  const r = app.rule || { ips: [], countries: [] };
  return `<div class="rule">
    <div class="hint">${t("rule_hint")}</div>
    ${allowEditor(r, app.id)}
    ${app.rule ? `<button class="btn small" style="margin-top:12px" data-op="remove_rule" data-app="${esc(app.id)}">${t("remove_rule")}</button>` : ""}
  </div>`;
}

// A steady colour per app name, so the list is easy to scan.
function avatarStyle(name) {
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) % 360;
  return `background:hsl(${h} 60% 50% / .16);color:hsl(${h} 55% 45%)`;
}

function appRow(a) {
  const fav = (S.favorites || []).includes(a.id);
  const favBtn = `<button class="fav-btn ${fav ? "on" : ""}" data-op="toggle_favorite" data-app="${esc(a.id)}" title="Favorite">${fav ? "★" : "☆"}</button>`;
  const st = !a.running ? `<span class="badge">${t("not_running")}</span>`
    : `<span class="badge ${esc(a.status)}">${a.status === "frozen" ? t("frozen") : a.status === "blocked" ? t("blocked") : t("running")}</span>`;
  const rules = a.enabled
    ? `<button class="btn small" data-rule="${esc(a.id)}">${a.rule ? t("own_rules") : t("shared_rules")} ▾</button>` : "";
  const toggle = a.custom
    ? `<button class="btn small danger" data-op="remove_custom" data-app="${esc(a.id)}">${t("remove")}</button>`
    : `<label class="switch"><input type="checkbox" data-toggle="${esc(a.id)}" ${a.enabled ? "checked" : ""}><span></span></label>`;
  const meta = a.custom ? esc((a.match || []).join(", ")) : (a.enabled ? st : "");
  return `<div class="item"><div class="avatar" style="${avatarStyle(a.name)}">${esc(a.name[0])}</div>
    <div><div class="name">${esc(a.name)}</div><div class="meta">${meta}</div></div>
    <div class="end">${a.custom ? st : ""}${favBtn}${rules}${toggle}</div></div>
    ${openRule === a.id && a.enabled ? ruleEditor(a) : ""}`;
}

function apps() {
  const favs = new Set(S.favorites || []);
  const byState = (a, b) => (favs.has(b.id) - favs.has(a.id)) || (b.enabled - a.enabled) || a.name.localeCompare(b.name);
  const pre = S.apps.filter((a) => !a.custom && !a.cli && !a.browser).sort(byState);
  const cli = S.apps.filter((a) => a.cli).sort(byState);
  const web = S.apps.filter((a) => a.browser).sort(byState);
  const cus = S.apps.filter((a) => a.custom);
  return `<div class="card list">${pre.map(appRow).join("")}</div>
  <h2>${t("cli_tools")}</h2>
  <p class="hint">${t("cli_hint")}</p>
  <div class="card list">${cli.map(appRow).join("")}</div>
  <h2>${t("browsers")}</h2>
  <p class="hint">${t("browsers_hint")}${S.goos === "darwin" ? t("browsers_safari") : ""}</p>
  <div class="card list">${web.map(appRow).join("")}</div>
  <h2>${t("custom")}</h2>
  <div class="card list">${cus.map(appRow).join("")}
    <div class="item"><div class="add" style="flex:1;margin:0">
      <input id="cName" placeholder="${t("custom_name")}" style="max-width:180px">
      <input id="cMatch" placeholder="${t("custom_match")}">
      <button class="btn" id="cAdd">${t("add_custom")}</button></div></div>
  </div>`;
}

function allowEditor(r, app = "") {
  const ips = r.ips.length ? r.ips.map((ip) => `<span class="chip selectable">${esc(ip)}<button title="${t("remove")}" data-op="remove_ip" data-app="${esc(app)}" data-value="${esc(ip)}">×</button></span>`).join("") : `<div class="empty">${t("no_ips")}</div>`;
  const cs = r.countries.length ? r.countries.map((c) => `<span class="chip">${country(c)}<button title="${t("remove")}" data-op="remove_country" data-app="${esc(app)}" data-value="${esc(c.code)}">×</button></span>`).join("") : `<div class="empty">${t("no_countries")}</div>`;
  const opts = countries.map((c) => `<option value="${esc(c.name)} (${esc(c.code)})">`).join("");
  return `<div class="k" style="margin-top:6px">${t("countries")}</div><div class="chips">${cs}</div>
    <div class="add"><input list="cl-${esc(app)}" data-addc="${esc(app)}" placeholder="${t("country_ph")}"><datalist id="cl-${esc(app)}">${opts}</datalist><button class="btn" data-addcbtn="${esc(app)}">${t("add")}</button></div>
    <div class="k" style="margin-top:14px">${t("ips")}</div><div class="chips">${ips}</div>
    <div class="add"><input data-addip="${esc(app)}" placeholder="${t("ip_ph")}"><button class="btn" data-addipbtn="${esc(app)}">${t("add")}</button></div>`;
}

function allow() {
  const profs = Object.entries(S.ruleProfiles || {}).sort(([a], [b]) => a.localeCompare(b));
  const profList = profs.map(([name, r]) => `<div class="item">
    <div><div class="name">${esc(name)} ${S.activeProfile === name ? `<span class="badge ok">${t("here")}</span>` : ""}</div>
    <div class="meta">${(r.countries || []).map((c) => c.code).concat(r.ips || []).join(", ") || "-"}</div></div>
    <div class="end">
      <button class="btn small ${S.activeProfile === name ? "primary" : ""}" data-op="switch_profile" data-value="${esc(S.activeProfile === name ? "" : name)}">${S.activeProfile === name ? t("prof_default") : "Use"}</button>
      <button class="btn small danger" data-op="delete_profile" data-value="${esc(name)}">${t("remove")}</button>
    </div></div>`).join("");
  return `<div class="card pad">${allowEditor(S.allow)}</div>
  <h2>${t("profiles")}</h2>
  <div class="card list">${profList}
    <div class="item"><div class="add" style="flex:1;margin:0">
      <input id="profName" placeholder="${t("prof_ph")}">
      <button class="btn" id="profAdd">${t("prof_save")}</button>
    </div></div>
  </div>`;
}

function networks() {
  const list = (S.trusted || []).map((n) => `<div class="item"><div class="avatar">${svg("networks")}</div>
    <div><div class="name">${esc(n.name)} ${n.current ? `<span class="badge ok">${t("here")}</span>` : ""}</div><div class="meta selectable">${t("router")} ${esc(n.id)}</div></div>
    <div class="end"><button class="btn small" data-rename="${esc(n.id)}" data-name="${esc(n.name)}">${t("rename")}</button><button class="btn small danger" data-op="untrust_network" data-value="${esc(n.id)}">${t("remove")}</button></div></div>`).join("");
  const cur = S.network ? "" : `<h2>${t("current_net")}</h2><div class="card pad">${S.netId
    ? `<div class="meta selectable">${t("router")} ${esc(S.netId)}</div><div class="add"><input id="netName" placeholder="${t("net_name")}"><button class="btn primary" id="trustBtn">${t("trust")}</button></div>`
    : `<div class="empty">${t("unknown_net")}</div>`}</div>`;
  return `${cur}<h2>${t("trusted_list")}</h2><div class="card list">${list || `<div class="item"><div class="empty">${t("no_trusted")}</div></div>`}</div>`;
}

function statsNumbers() {
  const tot = S.stats.days.reduce((a, d) => ({ saves: a.saves + d.saves, freezes: a.freezes + d.freezes, blocks: a.blocks + d.blocks, sec: a.sec + d.frozen_seconds }), { saves: 0, freezes: 0, blocks: 0, sec: 0 });
  return `<div class="stats">
    <div class="card stat"><div class="n">${tot.saves}</div><div class="l">${t("s_saves")}</div></div>
    <div class="card stat"><div class="n">${tot.freezes}</div><div class="l">${t("s_freezes")}</div></div>
    <div class="card stat"><div class="n">${tot.blocks}</div><div class="l">${t("s_blocks")}</div></div>
    <div class="card stat"><div class="n">${fmtDur(tot.sec)}</div><div class="l">${t("s_time")}</div></div>
  </div>`;
}

function chart() {
  const days = S.stats.days;
  const max = Math.max(1, ...days.map((d) => d.saves + d.blocks + Math.max(0, d.freezes - d.saves - d.blocks)));
  const W = 700, H = 150, bw = W / days.length;
  const bars = days.map((d, i) => {
    const x = i * bw + bw * 0.2, w = bw * 0.6;
    const other = Math.max(0, d.freezes - d.saves - d.blocks);
    const hs = (d.saves / max) * (H - 24), hb = (d.blocks / max) * (H - 24), ho = (other / max) * (H - 24);
    let y = H - 20;
    const seg = (h, c) => { if (h <= 0) return ""; y -= h; return `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="3" fill="${c}"/>`; };
    const label = d.date.slice(8) + "." + d.date.slice(5, 7);
    return seg(hs, "var(--ok)") + seg(hb, "var(--bad)") + seg(ho, "var(--warn)") +
      `<text x="${x + w / 2}" y="${H - 4}" text-anchor="middle" font-size="10" fill="var(--muted)">${label}</text>`;
  }).join("");
  return `<div class="card chart"><svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${bars}<line x1="0" x2="${W}" y1="${H - 20}" y2="${H - 20}" stroke="var(--line)"/></svg>
    <div class="legend"><span><i style="background:var(--ok)"></i>${t("legend_saves")}</span><span><i style="background:var(--bad)"></i>${t("legend_blocks")}</span><span><i style="background:var(--warn)"></i>${t("legend_other")}</span></div></div>`;
}

function stats() {
  const s = S.stats.session;
  return `${statsNumbers()}<h2>14 ${S.lang === "en" ? "days" : "дней"}</h2>${chart()}
    <h2>${t("session")}</h2><div class="card pad">${t("s_freezes")}: <b>${s.Freezes}</b> · ${t("legend_saves")}: <b>${s.Saves}</b> · ${t("legend_blocks")}: <b>${s.Blocks}</b> · ${t("s_time")}: <b>${fmtDur(s.FrozenSeconds)}</b></div>`;
}

function history() {
  if (!S.history || !S.history.length) return `<div class="card pad empty">${t("history_empty")}</div>`;
  return `<div class="card list hist">${S.history.map((h) => `<div class="item"><span class="dot ${esc(h.kind)}"></span><span class="time">${esc(h.date)} ${esc(h.time)}</span><span class="selectable">${esc(h.text)}</span></div>`).join("")}</div>`;
}

function toggleSet(key, title, desc, value) {
  return `<div class="set"><div class="txt"><b>${title}</b>${desc ? `<span>${desc}</span>` : ""}</div><label class="switch"><input type="checkbox" data-set="${key}" ${value ? "checked" : ""}><span></span></label></div>`;
}
function numSet(key, title, desc, value, unit = t("sec")) {
  return `<div class="set"><div class="txt"><b>${title}</b><span>${desc}</span></div><div class="field"><input type="number" min="0" data-num="${key}" value="${value}"> ${unit}</div></div>`;
}
function selSet(key, title, desc, value, opts) {
  return `<div class="set"><div class="txt"><b>${title}</b>${desc ? `<span>${desc}</span>` : ""}</div><div class="field"><select data-sel="${key}">${opts.map(([v, l]) => `<option value="${v}" ${v === value ? "selected" : ""}>${l}</option>`).join("")}</select></div></div>`;
}

function renderCalibResult() {
  if (!calibResult) return "";
  if (calibResult.ok) {
    const dnsStr = calibResult.dns_country ? ccName(calibResult.dns_country) : t("none");
    const v6Note = calibResult.ipv6_detected ? `<div class="calib-v6">⚠ ${t("calib_v6")}</div>` : "";
    return `<div class="calib-res ok"><b>✓ ${t("calib_ok")}</b>
      <div>${t("calib_home")}: <b>${ccName(calibResult.home_country)}</b> · ${t("calib_dns")}: <b>${dnsStr}</b> · ${t("calib_mode")}: <b>${esc(t("dns_" + calibResult.dns_check))}</b></div>
      ${v6Note}</div>`;
  }
  if (calibResult.vpn_still_on) {
    const ccPart = calibResult.detected_country ? ` (${ccName(calibResult.detected_country)})` : "";
    return `<div class="calib-res warn"><b>⚠ ${t("calib_vpn")}${ccPart}</b><div>${t("calib_vpn_hint")}</div></div>`;
  }
  const errTxt = calibResult.error === "no_internet" ? t("calib_no_net")
    : calibResult.error === "geo_failed" ? t("calib_geo_fail")
    : esc(calibResult.error || "Error");
  return `<div class="calib-res bad"><b>✕ ${errTxt}</b></div>`;
}

function settings() {
  const s = S.settings;
  const inf = S.infra?.config || {};
  const subs = inf.subdomains || {};
  const tgConfigured = S.telegram?.configured;
  const blockedStr = (s.dns_blocked_countries || []).join(", ");
  const curDNSInfo = S.dns ? `<div class="dns-cur muted">${t("dns_cur")}: <b class="selectable">${esc(S.dns)}</b>${S.dnsCountry ? ` · ${country(S.dnsCountry)}` : ""}</div>` : "";
  return `<h2>${t("g_protect")}</h2><div class="card">
    ${toggleSet("freeze_on_network_change", t("o_freeze"), t("o_freeze_d"), s.freeze_on_network_change)}
    ${toggleSet("freeze_on_sleep", t("o_sleep"), t("o_sleep_d"), s.freeze_on_sleep)}
    ${toggleSet("block_when_offline", t("o_offline"), t("o_offline_d"), s.block_when_offline)}
    ${toggleSet("close_apps", t("o_close_apps"), t("o_close_apps_d"), s.close_apps)}
    ${toggleSet("check_ipv6", t("o_ipv6"), t("o_ipv6_d"), s.check_ipv6)}
    ${toggleSet("flush_dns_on_change", t("o_flush_dns"), t("o_flush_dns_d"), s.flush_dns_on_change)}
    ${toggleSet("check_ai_routes", t("o_ai_routes"), t("o_ai_routes_d"), s.check_ai_routes)}
    ${toggleSet("check_timezone", t("o_tz"), t("o_tz_d"), s.check_timezone)}
    ${numSet("grace", t("o_grace"), t("o_grace_d"), s.grace)}
    ${numSet("close_timeout", t("o_close"), t("o_close_d"), s.close_timeout)}
    ${numSet("check_interval", t("o_interval"), t("o_interval_d"), s.check_interval)}
    ${numSet("min_agree", t("o_agree"), t("o_agree_d"), s.min_agree, "")}
  </div>
  <h2>${t("g_dns")}</h2><div class="card">
    ${selSet("dns_check", t("o_dns"), t("o_dns_d"), s.dns_check, [["off", t("dns_off")], ["warn", t("dns_warn")], ["block", t("dns_block")], ["strict", t("dns_strict")]])}
    <div class="set"><div class="txt"><b>${t("o_home_cc")}</b><span>${t("o_home_cc_d")}</span></div>
      <div class="field">
        <input id="homeCountryInput" maxlength="2" style="width:68px;text-transform:uppercase;text-align:center" value="${esc(s.home_country || "")}" placeholder="${t("home_cc_ph")}">
        <button class="btn small primary" id="homeCountrySave">${t("save")}</button>
        ${s.home_country ? `<button class="btn small" id="homeCountryClear">${t("clear")}</button>` : ""}
      </div>
    </div>
    <div class="set dns-blocked-set"><div class="txt"><b>${t("o_dns_blocked")}</b><span>${t("o_dns_blocked_d")}</span>
      <div class="add" style="margin-top:8px">
        <input id="dnsBlockedInput" value="${esc(blockedStr)}" placeholder="RU, BY, CN, HK, IR, KP, SY, CU, VE">
        <button class="btn small primary" id="dnsBlockedSave">${t("save")}</button>
        <button class="btn small" id="dnsBlockedReset">${t("reset_defaults")}</button>
      </div>
    </div></div>
    <div class="set dns-calib"><div class="txt">
      <b>${t("calib_t")}</b>
      <ol class="calib-steps">
        <li>${t("calib_s1")}</li>
        <li>${t("calib_s2")}</li>
        <li>${t("calib_s3")}</li>
      </ol>
      ${curDNSInfo}
      <div class="row" style="margin-top:10px">
        <button class="btn primary" id="dnsCalibRun" ${calibrating ? "disabled" : ""}>${calibrating ? `<span class="spin"></span> ${t("calib_running")}` : t("calib_btn")}</button>
      </div>
      ${renderCalibResult()}
    </div></div>
  </div>
  <h2>${t("g_iface")}</h2><div class="card">
    ${selSet("theme", t("o_theme"), "", s.theme || "system", [["system", t("th_sys")], ["light", t("th_light")], ["dark", t("th_dark")]])}
    ${selSet("menubar", t("o_menubar"), "", s.menubar, [["ip", t("mb_ip")], ["country", t("mb_country")], ["icon", t("mb_icon")]])}
    ${selSet("language", t("o_lang"), "", s.language, [["auto", t("lang_auto")], ["ru", "Русский"], ["en", "English"]])}
    ${toggleSet("notifications", t("o_notify"), "", s.notifications)}
  </div>
  <h2>${t("g_system")}</h2><div class="card">
    <div class="set"><div class="txt"><b>${t("o_autostart")}</b></div><label class="switch"><input type="checkbox" id="autostart" ${S.autostart ? "checked" : ""}><span></span></label></div>
    ${toggleSet("update_check", t("o_update"), t("o_update_d"), s.update_check)}
    ${toggleSet("auto_update", t("o_autoupd"), t("o_autoupd_d"), s.auto_update)}
    ${toggleSet("remote_control", t("o_remote"), t("o_remote_d"), s.remote_control)}
    ${toggleSet("ip_reputation_watch", t("o_repwatch"), t("o_repwatch_d"), s.ip_reputation_watch)}
  </div>
  <h2>${t("g_infra")}</h2><div class="card pad">
    <div class="hint">${t("infra_hint")}</div>
    <div class="infra-grid">
      <label>${t("infra_domain")}<input id="infDomain" value="${esc(inf.domain || "")}" placeholder="example.org"></label>
      <label>Main subdomain (API / Panel / IP / STUN)<input id="infSubApp" value="${esc(subs.app || "sync")}" placeholder="sync"></label>
      <label>DNS subdomain (kg-dns)<input id="infSubDNS" value="${esc(subs.dns || "ns1")}" placeholder="ns1"></label>
      <label>HTTPS port (0 = 443, e.g. 8443)<input id="infHTTPSPort" type="number" min="0" max="65535" value="${inf.https_port || 0}"></label>
      <label>STUN port (0 = 3478)<input id="infSTUNPort" type="number" min="0" max="65535" value="${inf.stun_port || 0}"></label>
      <label>${t("infra_cloud")}<input id="infCloud" value="${esc(inf.cloud_url || "")}" placeholder="https://sync.example.org:8443/api"></label>
      <label>${t("infra_update")}<input id="infUpdate" value="${esc(inf.update_url || "")}" placeholder="https://sync.example.org:8443/api/latest"></label>
      <label>${t("infra_dns")}<input id="infDNSHost" value="${esc(inf.dns_check_host || "")}" placeholder="ns1.example.org"></label>
      <label>${t("infra_pubkey")}<input id="infPubKey" value="${esc(inf.update_pubkey || "")}" placeholder="base64 Ed25519 key"></label>
    </div>
    <div class="row" style="margin-top:12px"><button class="btn primary" id="infSave">${t("infra_save")}</button></div>
    <div class="infra-preview selectable">
      API: <b>${esc(S.infra?.effective_cloud || "-")}</b> · DNS: <b>${esc(S.infra?.effective_dns || "-")}</b> · STUN: <b>${esc((S.infra?.effective_stun || []).join(", "))}</b> · Ext port: <b>${esc(S.extPort || "-")}</b>
    </div>
  </div>
  <h2>Telegram</h2><div class="card">
    <div class="set"><div class="txt"><b>${t("tg_t")}</b><span>${!tgConfigured ? t("tg_need_infra") : S.telegram?.linked ? t("tg_on") : S.telegram?.waiting ? t("tg_wait") : t("tg_d")}</span></div>
      <div class="field" style="gap:8px;display:flex;flex-wrap:wrap">${!tgConfigured ? "" : S.telegram?.linked
        ? `<button class="btn small" data-op="tg_test">${t("tg_test")}</button><button class="btn small" data-op="cloud_profile_push">${t("sync_push")}</button><button class="btn small" data-op="cloud_profile_pull">${t("sync_pull")}</button><button class="btn small danger" data-op="tg_unlink">${t("tg_off")}</button>`
        : `<button class="btn small primary" data-op="tg_link">${S.telegram?.waiting ? t("tg_again") : t("tg_link")}</button>`}</div></div>
  </div>
  <h2>${t("g_files")}</h2><div class="card pad" style="display:flex;gap:8px;flex-wrap:wrap">
    <button class="btn" data-op="open_config">${t("open_config")}</button>
    <button class="btn" data-op="open_log">${t("open_log")}</button>
    <button class="btn" data-op="report">${t("report")}</button>
  </div>`;
}

function about() {
  return `<div class="card about"><img src="icon.png" alt=""><div class="big">Kirins;Gate ${esc(S.version)}</div>
    <p>${t("about_text")}</p>
    <div class="links"><button class="btn" data-url="https://github.com/Kirin-110/kirinsgate">${t("github")}</button><button class="btn" data-url="https://github.com/Kirin-110/kirinsgate/issues">${t("telegram")} GitHub</button><button class="btn primary" data-url="${esc(S.studioUrl)}">${t("made")}</button></div>
    <p style="font-size:12px">Kirins;Gate (GPL-3.0) · ${t("license")}</p></div>
  ${S.notes && S.notes.length ? `<h2>${t("whats_new")} ${esc(S.version)}</h2>
  <div class="card notes"><ul>${S.notes.map((n) => `<li><b>${esc(n.title)}</b>${n.text ? ` - ${esc(n.text)}` : ""}</li>`).join("")}</ul>
  <button class="btn small" data-url="https://github.com/Kirin-110/kirinsgate/blob/main/CHANGELOG.md">${t("all_changes")}</button></div>` : ""}`;
}

// ---------- leak check ----------

function ccName(code) {
  const c = countries.find((x) => x.code === code);
  return code ? (c ? country(c) : esc(code)) : "?";
}

// Each finding: a level (ok, warn, bad, info), a title and a line of explanation.
function leakFindings(r) {
  const out = [];
  const v4 = r.v4.filter((a) => !a.error), ips = [...new Set(v4.map((a) => a.ip))];
  const addr = (a) => `<b class="selectable">${esc(a.ip)}</b> · ${ccName(a.country)}`;
  if (!v4.length) out.push(["warn", t("lk_v4"), t("lk_v4_none")]);
  else if (ips.length > 1) out.push(["bad", t("lk_v4"), `${t("lk_v4_split")} ${ips.map((ip) => addr(v4.find((a) => a.ip === ip))).join(", ")}`]);
  else if (!v4[0].allowed) out.push(["warn", t("lk_v4"), `${addr(v4[0])}. ${t("lk_v4_notallowed")}`]);
  else out.push(["ok", t("lk_v4"), `${addr(v4[0])}. ${t("lk_v4_ok")}`]);

  if (!r.proxy) out.push(["info", t("lk_direct"), t("lk_direct_none")]);
  else {
    const d = r.direct.find((a) => !a.error);
    if (!d || ips.includes(d.ip)) out.push(["ok", t("lk_direct"), `${t("lk_direct_ok")} <span class="muted">(${esc(r.proxy)})</span>`]);
    else if (!d.allowed) out.push(["bad", t("lk_direct"), `${addr(d)}. ${t("lk_direct_bad")}`]);
    else out.push(["warn", t("lk_direct"), `${addr(d)}. ${t("lk_direct_warn")}`]);
  }

  if (r.v6off) out.push(["info", t("lk_v6"), t("lk_v6_off")]);
  else {
    const v6 = r.v6.filter((a) => !a.error);
    if (!v6.length) out.push(["ok", t("lk_v6"), t("lk_v6_none")]);
    else if (v6.some((a) => !a.allowed)) out.push(["bad", t("lk_v6"), `${addr(v6.find((a) => !a.allowed))}. ${t("lk_v6_bad")}`]);
    else out.push(["ok", t("lk_v6"), `${addr(v6[0])}. ${t("lk_v6_ok")}`]);
  }

  if (!r.dns) out.push(["info", t("lk_dns"), t("lk_dns_none")]);
  else if (v4.length && r.dns.country && v4[0].country && r.dns.country !== v4[0].country) out.push(["warn", t("lk_dns"), `${addr(r.dns)}. ${t("lk_dns_warn")}`]);
  else out.push(["ok", t("lk_dns"), `${addr(r.dns)}. ${t("lk_dns_ok")}`]);

  out.push(["info", t("lk_web"), t("lk_web_d")]);
  return out;
}

function leaks() {
  const L = S.leaks || {};
  const rep = L.report?.reputation || S.reputation;
  const repBtn = S.telegram?.configured ? `<button class="btn" data-op="check_reputation">${t("rep_check")}</button>` : "";
  const btn = `<div style="display:flex;gap:8px">${repBtn}<button class="btn primary" data-op="check_leaks" ${L.running ? "disabled" : ""}>${L.running ? t("lk_running") : L.report ? t("lk_again") : t("lk_run")}</button></div>`;
  const repCard = rep ? `<h2>${t("rep_title")}</h2><div class="card pad"><b>${esc(rep.ip)}</b> — Score: <b>${rep.score}/100</b> (${esc(rep.level)}) · ${esc(rep.asn || "")} ${esc(rep.org || "")} ${rep.flags && rep.flags.length ? `· Flags: <b>${rep.flags.map(esc).join(", ")}</b>` : ""}</div>` : "";
  if (!L.report) return `<div class="card pad leak-start">${btn}</div>${repCard}`;
  const f = leakFindings(L.report);
  if (L.report.timezone) {
    f.push([L.report.timezone.mismatch ? "warn" : "ok", t("lk_tz"), `${esc(L.report.timezone.zone)} (${esc(L.report.timezone.zone_country)}) vs ${esc(L.report.timezone.ip_country)}`]);
  }
  const worst = f.some((x) => x[0] === "bad") ? "bad" : f.some((x) => x[0] === "warn") ? "warn" : "ok";
  const at = new Date(L.report.at).toLocaleTimeString(S.lang === "en" ? "en-GB" : "ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const icon = { ok: "check", warn: "snow", bad: "stop", info: "about" };
  const rows = (list) => list.map((a) => `<tr><td class="muted">${esc(a.service.replace(/^https?:\/\//, ""))}</td><td class="selectable">${a.error ? `<span class="muted">${t("lk_noans")}</span>` : esc(a.ip)}</td><td>${a.error ? "" : ccName(a.country)}</td></tr>`).join("");
  const aiBlock = L.report.ai_routes && L.report.ai_routes.length
    ? `<h2>${t("lk_ai")}</h2><div class="card pad"><table class="lk-table">${L.report.ai_routes.map((a) => `<tr><td>${esc(a.service)}</td><td class="selectable">${a.error ? t("lk_noans") : esc(a.ip || "-")}</td><td>${a.country ? ccName(a.country) : ""}</td><td>${a.latency_ms} ms</td></tr>`).join("")}</table></div>`
    : "";
  return `<div class="card leak-sum ${worst}"><div class="orb">${svg(icon[worst])}</div>
      <div><div class="title">${t("lk_" + worst)}</div><div class="sub">${t("lk_at")} ${esc(at)}</div></div><span class="grow"></span>${btn}</div>
    ${repCard}
    <div class="card list">${f.map(([lv, title, text]) => `<div class="item leak ${lv}"><span class="lv">${svg(icon[lv])}</span><div><div class="name">${title}</div><div class="meta">${text}</div></div></div>`).join("")}</div>
    ${aiBlock}
    <h2>${t("lk_services")}</h2>
    <div class="card pad"><table class="lk-table">${rows(L.report.v4)}${rows(L.report.direct || [])}${rows(L.report.v6 || [])}</table></div>`;
}

const RENDER = { overview, apps, allow, networks, leaks, stats, history, settings, about };

function nav() {
  const bad = S.status === "frozen" || S.status === "blocked";
  document.getElementById("nav").innerHTML = PAGES.map((p) =>
    `<a href="#${p}" class="${p === page ? "on" : ""}">${svg(p)}<span>${t(p)}</span>${p === "overview" && bad ? `<span class="badge ${S.status}">!</span>` : ""}</a>`).join("");
  document.getElementById("ver").textContent = S.version;
  document.getElementById("studio").dataset.url = S.studioUrl;
}

function render() {
  if (!PAGES.includes(page)) page = "overview";
  document.documentElement.lang = S.lang;
  const th = S.settings?.theme || "system";
  if (th === "light" || th === "dark") document.documentElement.dataset.theme = th;
  else delete document.documentElement.dataset.theme;
  nav();
  const main = document.getElementById("main");
  const keep = main.scrollTop;
  main.innerHTML = `<div class="page"><h1>${t(page)}</h1><p class="lead">${t("lead_" + page) === "lead_" + page ? "" : t("lead_" + page)}</p>${RENDER[page]()}</div>`;
  main.scrollTop = keep;
}

// Re-render on changes, but never under the user's fingers.
async function refresh(force = false) {
  try {
    const r = await fetch("/api/state");
    if (!r.ok) return;
    const txt = await r.text();
    if (!force && txt === lastJSON) return;
    lastJSON = txt;
    S = JSON.parse(txt);
    const a = document.activeElement;
    if (!force && a && a.closest("main") && (a.tagName === "INPUT" || a.tagName === "SELECT")) return;
    render();
  } catch (_) { /* Kirins;Gate restarting: try again on the next tick */ }
}

// ---------- events ----------

function countryCode(v) {
  const m = /\(([A-Za-z]{2})\)\s*$/.exec(v.trim());
  if (m) return m[1].toUpperCase();
  const byName = countries.find((c) => c.name.toLowerCase() === v.trim().toLowerCase());
  return byName ? byName.code : v.trim().toUpperCase();
}

document.addEventListener("click", async (e) => {
  const el = e.target.closest("[data-op],[data-url],[data-go],[data-rule],[data-addcbtn],[data-addipbtn],[data-rename],#cAdd,#trustBtn,#profAdd,#infSave,#homeCountrySave,#homeCountryClear,#dnsBlockedSave,#dnsBlockedReset,#dnsCalibRun");
  if (!el) return;
  e.preventDefault();
  if (el.id === "homeCountrySave") {
    const val = document.getElementById("homeCountryInput").value.trim().toUpperCase();
    if (await api("set_home_country", { value: val })) toast(t("saved"));
    return;
  }
  if (el.id === "homeCountryClear") {
    if (await api("set_home_country", { value: "" })) toast(t("saved"));
    return;
  }
  if (el.id === "dnsBlockedSave") {
    const val = document.getElementById("dnsBlockedInput").value.trim();
    if (await api("set_dns_blocked_countries", { value: val })) toast(t("saved"));
    return;
  }
  if (el.id === "dnsBlockedReset") {
    if (await api("reset_dns_blocked_countries")) toast(t("saved"));
    return;
  }
  if (el.id === "dnsCalibRun") {
    if (calibrating) return;
    calibrating = true;
    calibResult = null;
    render();
    try {
      const r = await fetch("/api/calibrate-dns", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      calibResult = await r.json().catch(() => ({ ok: false, error: r.statusText }));
    } catch (err) {
      calibResult = { ok: false, error: "no_internet" };
    } finally {
      calibrating = false;
      await refresh(true);
      render();
    }
    return;
  }
  if (el.id === "profAdd") {
    const name = document.getElementById("profName").value.trim();
    if (name && await api("save_profile", { value: name })) toast(t("saved"));
    return;
  }
  if (el.id === "infSave") {
    const inf = {
      domain: document.getElementById("infDomain").value.trim(),
      subdomains: {
        app: document.getElementById("infSubApp").value.trim() || "sync",
        dns: document.getElementById("infSubDNS").value.trim() || "ns1",
      },
      https_port: +document.getElementById("infHTTPSPort").value || 0,
      stun_port: +document.getElementById("infSTUNPort").value || 0,
      cloud_url: document.getElementById("infCloud").value.trim(),
      update_url: document.getElementById("infUpdate").value.trim(),
      dns_check_host: document.getElementById("infDNSHost").value.trim(),
      update_pubkey: document.getElementById("infPubKey").value.trim(),
    };
    if (await api("save_infra", { settings: inf })) toast(t("saved"));
    return;
  }
  if (el.dataset.url) return api("open_url", { value: el.dataset.url });
  if (el.dataset.go) { location.hash = el.dataset.go; return; }
  if (el.dataset.rule !== undefined) { openRule = openRule === el.dataset.rule ? null : el.dataset.rule; return render(); }
  if (el.dataset.addcbtn !== undefined) {
    const app = el.dataset.addcbtn, inp = document.querySelector(`[data-addc="${CSS.escape(app)}"]`);
    if (!inp.value.trim()) return;
    if (app && !S.apps.find((a) => a.id === app).rule) await api("set_rule", { app, countries: [countryCode(inp.value)] });
    else await api("add_country", { app, value: countryCode(inp.value) });
    return;
  }
  if (el.dataset.addipbtn !== undefined) {
    const app = el.dataset.addipbtn, inp = document.querySelector(`[data-addip="${CSS.escape(app)}"]`);
    if (!inp.value.trim()) return;
    if (app && !S.apps.find((a) => a.id === app).rule) await api("set_rule", { app, ips: [inp.value.trim()] });
    else await api("add_ip", { app, value: inp.value.trim() });
    return;
  }
  if (el.dataset.rename) {
    // Inline rename (WebKit windows have no prompt()).
    const row = el.closest(".item"), nameEl = row.querySelector(".name");
    nameEl.innerHTML = `<input class="rn" value="${esc(el.dataset.name)}" style="border:1px solid var(--line);border-radius:8px;padding:4px 8px">`;
    const inp = nameEl.querySelector("input");
    inp.focus();
    inp.select();
    const done = async () => { inp.onblur = null; if (inp.value.trim()) await api("rename_network", { app: el.dataset.rename, value: inp.value }); else render(); };
    inp.onblur = done;
    inp.onkeydown = (k) => { if (k.key === "Enter") inp.blur(); if (k.key === "Escape") { inp.onblur = null; render(); } };
    return;
  }
  if (el.id === "cAdd") {
    const name = document.getElementById("cName").value, match = document.getElementById("cMatch").value.split(",");
    if (await api("add_custom", { value: name, ips: match })) toast(t("saved"));
    return;
  }
  if (el.id === "trustBtn") return api("trust_network", { value: document.getElementById("netName").value });
  const d = el.dataset;
  if (d.op === "remove_rule" && openRule === d.app) openRule = null;
  await api(d.op, { app: d.app || "", value: d.value || "" });
});

document.addEventListener("change", async (e) => {
  const el = e.target;
  if (el.id === "pauseSel" && el.value !== "") return api("pause", { minutes: +el.value });
  if (el.id === "profSel") return api("switch_profile", { value: el.value });
  if (el.dataset.toggle) return api("toggle_app", { app: el.dataset.toggle });
  if (el.id === "autostart") return api("autostart", { value: el.checked ? "on" : "off" });
  const set = (k, v) => api("settings", { settings: { [k]: v } }).then((ok) => ok && toast(t("saved")));
  if (el.dataset.set) return set(el.dataset.set, el.checked);
  if (el.dataset.num) return set(el.dataset.num, +el.value);
  if (el.dataset.sel) return set(el.dataset.sel, el.value);
});

document.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  const el = e.target;
  const btn = el.dataset.addc !== undefined ? document.querySelector(`[data-addcbtn="${CSS.escape(el.dataset.addc)}"]`)
    : el.dataset.addip !== undefined ? document.querySelector(`[data-addipbtn="${CSS.escape(el.dataset.addip)}"]`)
    : el.id === "homeCountryInput" ? document.getElementById("homeCountrySave")
    : el.id === "dnsBlockedInput" ? document.getElementById("dnsBlockedSave")
    : el.id === "netName" ? document.getElementById("trustBtn") : el.id === "cMatch" ? document.getElementById("cAdd") : null;
  if (btn) btn.click();
});

window.addEventListener("hashchange", () => { page = location.hash.slice(1); openRule = null; render(); });

(async () => {
  await refresh(true);
  countries = await fetch("/api/countries").then((r) => r.json()).catch(() => []);
  if (page === "allow" || page === "apps") render();
  setInterval(refresh, 1000);
})();
