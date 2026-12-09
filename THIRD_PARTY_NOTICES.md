# Third-party notices

The shared Windows and macOS desktop shell includes Slint 1.19.1 from SixtyFPS GmbH under the [Slint Royalty-free Desktop, Mobile, and Web Applications License 2.0](Sources/CommutatorDesktop/LICENSE-Slint.md). Both packages include the license text. The standard Slint attribution widget is available from **Коммутатор → О программе** and from the system tray menu.

The shared routing core links the Rust crates serde, serde_json, base64, idna, idna_adapter, smallvec, utf8_iter, displaydoc, stable_deref_trait, utf_types, itoa and memchr (MIT or Apache-2.0, memchr also Unlicense), zmij (MIT), miniz_oxide (MIT, Zlib or Apache-2.0), adler2 (0BSD, MIT or Apache-2.0) and the ICU4X crates icu_normalizer, icu_properties, icu_collections, icu_provider, icu_locale_core, zerovec, zerotrie, zerofrom, yoke, tinystr, writeable, litemap and potential_utf (Unicode License v3). Exact versions are pinned in `Sources/CommutatorRouting/Cargo.lock`.

Commutator запускает следующие независимые исполняемые компоненты. Их исходные архивы и контрольные суммы добавляются в release bundle скриптом `build-vpn-tools.sh`.

- OpenVPN Community `v2.6.23` — GNU GPL version 2. Source: https://github.com/OpenVPN/openvpn/tree/v2.6.23
- amneziawg-go `v3.1.20260828` — MIT License. Source: https://github.com/amnezia-vpn/amneziawg-go/tree/v3.1.20260828
- amneziawg-tools `v3.1.20260812` (`awg`) — GNU GPL version 2. Source: https://github.com/amnezia-vpn/amneziawg-tools/tree/v3.1.20260812
- Xray-core `v26.9.30` (`xray`) — Mozilla Public License 2.0. Source: https://github.com/XTLS/Xray-core/tree/v26.9.30

Пакет Windows включает файлы движков из официальных дистрибутивов:

- OpenVPN Community `2.6.23-I002` и подписанный TAP-Windows6 `9.27.0`. [Поставка и исходники OpenVPN](https://community.openvpn.net/Downloads) · [Релиз TAP-Windows6](https://github.com/OpenVPN/tap-windows6/releases/tag/9.27.0)
- AmneziaWG for Windows `3.1.0`, проект под лицензией MIT. [Релиз](https://github.com/amnezia-vpn/amneziawg-windows-client/releases/tag/3.1.0) · [Лицензия](https://github.com/amnezia-vpn/amneziawg-windows-client/tree/3.1.0#license)
- Архив Xray-core `v26.9.30` для Windows x64 включает Wintun. [Релиз Xray](https://github.com/XTLS/Xray-core/releases/tag/v26.9.30) · [Условия поставки подписанных DLL Wintun](https://www.wintun.net/#download)

Названия OpenVPN, WireGuard и AmneziaWG принадлежат соответствующим правообладателям и не означают их одобрения Commutator.
