# Тексты лицензий крейтов без файла лицензии

Некоторые крейты Rust опубликованы без файла лицензии. Для них `scripts/third-party-licenses.ps1` берёт тексты из папки с именем репозитория крейта (последняя часть поля `repository`). Тексты взяты 9 декабря 2026 года из основных веток репозиториев:

| Папка | Репозиторий | Коммит | Крейты |
| --- | --- | --- | --- |
| `accesskit` | AccessKit/accesskit | `f0a9cb92e8fe` | accesskit, accesskit_consumer, accesskit_macos, accesskit_windows, accesskit_winit |
| `objc2` | madsmtm/objc2 | `b98d2a3e0f7b` | objc-sys, objc2, objc2-*, block2 |
| `clipboard-win` | DoumanAsh/clipboard-win | `a71229f8eab0` | clipboard-win |
| `lyon` | nical/lyon | `2b484f04b017` | lyon_algorithms, lyon_extra, lyon_geom, lyon_path |
| `rspolib` | mondeja/rspolib | `12343ca23f0c` | rspolib |
| `taffy` | DioxusLabs/taffy | `6d53ad8f1512` | taffy |
| `rust-dispatch` | SSheldon/rust-dispatch | `f540a2d8ccae` | dispatch |

В репозитории `rust-dispatch` текста лицензии нет. Его файл — стандартный текст MIT с автором из `Cargo.toml` крейта.

Если сборка текстов сообщает о новом крейте без лицензии, положите тексты из его репозитория в новую папку и дополните таблицу.
