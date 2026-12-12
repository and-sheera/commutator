# Project
Commutator — оконное приложение для macOS 14+ со значком в строке меню (Apple Silicon): сколько угодно VPN (OpenVPN, AmneziaWG, Xray) одновременно. Трафик раскладывается по направлениям: у каждого своё название, свой VPN и свои правила, а приоритет задаёт порядок направлений. Пользователи — не разработчики. Раздаётся неподписанным .pkg через GitHub Releases, без Apple Developer ID.
README.md — для пользователей, DEVELOP.md — сборка, релизы, устройство.

Общая оболочка находится в `Sources/CommutatorDesktop`. Раскладка следует окну macOS. Окно Slint использует штатный клиент именованного канала на Windows и действующий XPC-клиент в подписанном приложении на macOS. Значок и меню трея строит оболочка по меню строки меню macOS. Подтверждения и ошибки маршрутов, VPN и выхода из приложения показывает сама оболочка. В Windows клиент открывает выбор файлов и диалоги обслуживания, проверяет сайт и ping серверов из сеанса оператора. Служба объясняет выбранный маршрут, проверяет DNS направления и сервер Xray. Соединения TCP для «Трафика» служба записывает только в памяти. В копируемый журнал передаются только версии, технические состояния, типы VPN и обезличенные записи DNS.

Стендовая сборка `Sources/VPNRouterWindows` поддерживает направления с OpenVPN TUN, AmneziaWG, WireGuard, ссылками и подписками Xray и прямым выходом. Служба выбирает DNS по порядку направлений и определяет путь IPv4 и IPv6 с учётом доменов, сетей и правил OpenVPN. Сохраняет отдельную настройку блокировки при обрыве для каждого направления и меняет только затронутые подключения. Системная служба Коммутатора управляет VPN, системной политикой DNS, маршрутами IPv4 и IPv6 и фильтрами Windows Filtering Platform. IPv6 направления идёт в его VPN, только если тот поддерживает IPv6, иначе фильтры его блокируют, как PF на Mac. Операторы из группы `Commutator Operators` управляют маршрутизацией и профилями через локальный именованный канал. При установке доступ оператора должен работать в текущем сеансе. Служба сверяет актуальный состав группы перед каждой командой. При изменении импорта, хранения или запуска сохраняйте границы доверия [OpenVPN](DEVELOP.md#сохранённые-профили-openvpn), [AmneziaWG и WireGuard](DEVELOP.md#профили-amneziawg-и-wireguard) и [Xray](DEVELOP.md#профили-xray). Живую сеть проверяйте на отдельном стенде.

Для инженерных навыков Matt Pocock читайте [Agent skills](CLAUDE.md#agent-skills).

# Commands
Для отдельной приёмки macOS на Mac выполните `zsh scripts/build-routing-core-macos.sh swift build` и `make test`. Приложение собирает `make app`, пакет — `make installer`.
Общее ядро маршрутизации — Rust 1.95+. Запустите `cargo test --locked --manifest-path Sources/CommutatorRouting/Cargo.toml --target-dir Build/RoutingCore`.
Windows — для задач с живой проверкой DNS, IPv4 или WFP начните с [проверки готовности VMware](scripts/windows-stand/directions/README.md). Для проверок службы запустите `scripts/build-windows.ps1 -Test` в Windows PowerShell. Остальные сценарии описаны в [инструкции стенда](DEVELOP.md#стенд-windows).
Windows — единый установщик собирает `scripts/build-windows-installer.ps1 -InnoCompiler <путь к ISCC.exe>` с Inno Setup 7.1.1 или новее. Ручной ZIP стенда собирает `scripts/build-windows.ps1 -Package`. Проверяйте один и тот же EXE на отдельных чистых ВМ Windows 10 21H2 x64 и Windows 11 x64. В приёмку входят установка, обновление, откат при отказе и удаление. [Поставка Windows](DEVELOP.md#пакет-для-windows)
Оболочка Slint — Rust 1.95+ и Cargo с `Cargo.lock`. Отдельное окно Windows собирает `scripts/build-desktop-windows.ps1`, связку Slint и Swift на Mac — `zsh scripts/build-desktop-macos.sh`.
make release публикует релиз — агенту не запускать.
make app требует полный Xcode: actool собирает Config/Symbols.xcassets (свои SF Symbols: kommutator.bar.* — строка меню, kommutator.off — «Обзор»).
После замены Config/IconArtwork.png или правки scripts/make-icon.swift — make icon, результат коммитится. Значок и картинки мастера для Windows scripts/windows-branding.ps1 делает при каждой сборке.
После изменения Cargo.lock ядра или оболочки — `pwsh -File scripts/third-party-licenses.ps1`, THIRD_PARTY_LICENSES.txt коммитится. Сборки пакетов падают, если крейта в нём нет.

# Conventions
- Имя в интерфейсе и текстах — «Коммутатор» (склоняется), его задаёт Config/ru.lproj/InfoPlist.strings. Латиницей — Commutator: файл .app, pkg, репозиторий. CFBundleDisplayName в AppInfo.plist совпадает с именем файла, иначе Finder не подставит русское имя.
- Не переименовывать, иначе сломается обновление установленных копий: com.vpnrouter.*, VPNRouter*, VPNROUTER_*, PF-anchor com.apple/vpn-router, /var/log/vpn-router.log, /var/run/vpn-router-pf.conf.
- Спецификации, планы, задачи и разборы храните в `local/` (в `.gitignore`). При постановке и закрытии задач применяйте [правила приёмки трекера](docs/agents/issue-tracker.md#приёмка).
- В `Build/` храните штатные выходы скриптов сборки и общие кэши `Build/Slint` и `Build/RoutingCore`. Для повторных прогонов используйте эти кэши. Разовые сценарии, логи, снимки, тестовые установщики и нужные для приёмки материалы складывайте в `local/<задача>/`. Локальные инструменты храните в `local/build-tools/` или в общей среде разработчика. Временные файлы удаляйте после прогона, в том числе при ошибке.
- CommutatorRouting и VPNRouterCore вычисляют политику без системных вызовов. На macOS маршруты, PF и DNS меняет только VPNRouterDaemon (root) и только через CommandRunner. VPNRouterApp — UI и XPC-клиент без root.
- В Windows используйте [решения ядра для текущей конфигурации](DEVELOP.md#решения-маршрутизации-windows) для DNS, маршрутов, WFP и объяснения пути. Общие примеры Rust и службы находятся в `Sources/CommutatorRouting/tests/policy.json`.
- В Windows [базовая блокировка WFP](DEVELOP.md#блокировка-при-аварии-службы-windows) переживает сеанс туннелей. Сохраняйте ключи подуровня и фильтров при обновлении. Команда `--recover-network` меняет систему, запускать только по явной просьбе на стенде.
- Тексты для пользователя — по-русски, комментарии в коде — по-английски и объясняют «почему».
- При изменении оболочки Slint сверяйте интерфейс и пользовательские сценарии с прежним окном macOS в `Sources/VPNRouterApp/VPNRouterApp.swift`. На Windows сохраняйте состав, порядок и раскладку разделов, названия действий и результат сценариев. Системные диалоги, рамка окна и значок оформляются средствами соответствующей ОС. Расхождения фиксируйте в локальном трекере до приёмки.
- Интерфейс — по максимуму из готового SwiftUI: стандартные контролы, стили и раскладки (Form, List, Table, Picker, Toggle, `.bordered`/`.borderedProminent`, системные листы и меню). Своё — только если готового нет: без самодельных кнопок, значков-бейджей, хитбоксов (`contentShape`), подобранных вручную размеров и отступов. Прежде чем писать своё, объясни, почему стандартное не подходит. В одной Form id строк во всех ForEach должны быть уникальны на всю страницу: Form — одна таблица, и совпавшие id разных секций ломают раскладку.
- Версия живёт в Config/AppInfo.plist и VPNRouterVersion.current, меняет обе make version. Разойдутся — приложение будет просить пароль при каждом запуске.
- Config/com.vpnrouter.daemon*.plist — пара: меняешь один, поправь второй. scripts/build-app.sh переписывает их env при сборке.
- Профили и пароли хранит только daemon в /var/db/com.vpnrouter. Пароль в приложение не отдаётся, Keychain не используется.
- Журнал обезличен: LogRedactor прячет серверы, публичные адреса, почту, поля сертификатов и ключи. Имена сайтов, которые резолвит пользователь, не пишем никогда. Названия направлений пишем как есть — это решение пользователя. Новое имя сервера регистрируй через TunnelLog.register(host:). VPNROUTER_LOG_RAW=1 и VPNROUTER_ALLOW_UNSIGNED=1 — только в ad-hoc dev-сборке. Проверку XPC-клиента не ослаблять.
- AdminAuthorization в AppModel должен жить, пока daemon не восстановит его из external form, иначе daemon отклонит.
- VPNROUTER_DEMO=1 — выдуманные данные для скриншота README (AppModel.fillDemo). В этом режиме XPCClient не обращается к daemon, а настройки не сохраняются. Новый путь к daemon или к UserDefaults закрывай так же.
- Новый системный файл установщика добавляй в scripts/uninstall.sh.
- Обновление из приложения ставит daemon без пароля (RouterDaemon.installUpdate): только та же подпись и только новее, скрипты pkg не выполняются, работает scripts/install-update.sh из проверенного бандла. Эти проверки не ослаблять. Удаление без пароля (RouterDaemon.uninstall) проверяется так же и запускает uninstall.sh только из /Library/PrivilegedHelperTools/com.vpnrouter. Новый daemon обязан читать /var/db/com.vpnrouter/state.json старого: новые поля только необязательные. Настройки из версий до направлений переводятся под фиксированные LegacyIDs — не менять их, иначе приложение и daemon разойдутся.
- Обновление из окна Windows требует действительную подпись Authenticode закреплённого при установке издателя и строго более новую версию. Перед повышенным запуском проверяйте защищённую копию пакета. Сохраняйте каталог профилей и восстанавливайте состояние маршрутизации при обновлении из окна и его откате.
- Режим один. Новая установка начинается с трёх направлений под LegacyIDs work/personal/direct (RouterSettings()): «Работа» и «Личный» без VPN — .unset и выключены, не «напрямую». Список направления для остального трафика не применяется и живёт в UserDefaults simple-parked, не в RouterSettings.
- Версии движков меняются синхронно в scripts/build-vpn-tools.sh и THIRD_PARTY_NOTICES.md.
- Тесты VPNRouterCore — swift-testing, все в Tests/VPNRouterCoreTests/CoreTests.swift. Проверки службы Windows находятся в Tests/VPNRouterWindowsTests/ServiceTests.cs.

# Boundaries
MUST: отвечать кратко и по делу
MUST: держать актуальными AGENTS.md, README.md и DEVELOP.md
MUST NOT: подключать новые пакеты (SwiftPM, brew) без обсуждения
Для задач используйте `git status` и `git diff`. После проверок создайте отдельный локальный коммит через `git add` и `git commit` только с изменениями этой задачи. `git push` выполняйте по отдельной явной просьбе.
MUST NOT: открывать личные VPN-профили и ключи (.ovpn, .conf, ссылки подписок) — спрашивай пользователя
MUST NOT: без явной просьбы запускать то, что меняет сеть или систему (sudo, pfctl, route, networksetup, make install, сам daemon)
