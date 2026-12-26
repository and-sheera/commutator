# Third-party notices

Пакеты с Mihomo для Windows и macOS запускают неизменённый [Mihomo 1.19.35](https://github.com/MetaCubeX/mihomo/tree/v1.19.35) отдельным процессом. Текст [лицензии GPLv3](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/LICENSE) включён в THIRD_PARTY_LICENSES.txt на Windows и Contents/Resources/LICENSE-mihomo на macOS.

Пробные варианты Windows и macOS дополнительно запускают [sing-box 1.14.9](https://github.com/SagerNet/sing-box/tree/v1.14.9) как отдельный процесс. [Исходный релиз и лицензия](https://github.com/SagerNet/sing-box/blob/v1.14.9/LICENSE). Windows включает текст лицензии в THIRD_PARTY_LICENSES.txt, macOS — в Contents/Resources/LICENSE-sing-box. Эти варианты предназначены для локальной проверки.

The shared Windows and macOS desktop shell includes Slint 1.19.1 from SixtyFPS GmbH under the [Slint Royalty-free Desktop, Mobile, and Web Applications License 2.0](Sources/CommutatorDesktop/LICENSE-Slint.md). Both packages include the license text. The standard Slint attribution widget is available from **Коммутатор → О программе** and from the system tray menu.

The shared routing core and the desktop shell link Rust crates under MIT, Apache-2.0, Unicode-3.0, BSD, Zlib, BSL-1.0, ISC and similar permissive licenses. [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt) lists every crate, its version and platforms, and carries their license texts; both packages include it. `scripts/third-party-licenses.ps1` builds it from `Sources/CommutatorRouting/Cargo.lock` and `Sources/CommutatorDesktop/Cargo.lock`. Crates published without a license text take theirs from their repositories, kept in [Config/ThirdPartyLicenses](Config/ThirdPartyLicenses/README.md).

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

## Circle Flags

The desktop connection check uses [Circle Flags](https://github.com/HatScripts/circle-flags/tree/0f94d537e974943ed747e05f9f2c97b4320f85b4) by HatScripts, rasterized into a local PNG sprite sheet.

### MIT License

Copyright (c) 2026 HatScripts

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
