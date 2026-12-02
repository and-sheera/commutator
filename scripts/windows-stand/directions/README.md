# Приёмка направлений на VMware

В начале задачи, требующей прогона DNS, IPv4 или WFP, проверьте готовность стенда. Проверка должна подтвердить доступ к обеим ВМ, активную лицензию и интерактивный сеанс обычного оператора.

```powershell
.\scripts\test-windows-stand-readiness.ps1 -WindowsGuestFolder Windows-directions-11 -CheckWindow
```

| Компонент | Значение |
| --- | --- |
| Windows | `local/windows-stand/Windows-directions-11/Commutator.vmx`, Windows 11 Enterprise LTSC 2024 Evaluation x64 en-US, сборка 26100 |
| ISO | `local/windows-stand/media/windows11-ltsc-evaluation.iso`, SHA-256 `67CEC5865EAA037A72DDC633A717A10A2BED50778862267223DDB9C60EF5DA68` |
| Сеть | Обе ВМ в частном сегменте VMware. Windows использует `172.23.88.3`, Linux `172.23.88.1`. При подготовке NAT используется для активации и отключается до прогона. |
| Оператор | Войдите в гостевой Windows как `commutatorqa`. При повторном входе используйте `operator-password.txt` из каталога этой ВМ. |
| Linux | `local/windows-stand/Linux/Commutator.vmx`. Синтетический профиль стенда находится в `local/windows-stand/fixtures/stand.ovpn`. |

[Официальный образ Microsoft](https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise) · [Подготовка и результаты предыдущих прогонов](../../../local/windows-stand/README.md)

Хостовая проверка синтаксиса и пути к PowerShell выполняется в Windows CI и запускается отдельно без VMware.

```powershell
powershell.exe -NoProfile -File .\scripts\windows-stand\directions\check.ps1
```

Соберите проверяемый бинарник Windows и запустите приёмку с новым идентификатором из десяти шестнадцатеричных символов.

```powershell
.\scripts\build-windows.ps1 -Test
.\scripts\windows-stand\directions\run.ps1 -RunId 0123456789
```

Прогон проверяет три OpenVPN в обычном окне, общий профиль, сохранение PID при изменении направления, системный DNS и HTTPS на нужных интерфейсах, смену направления для остального трафика и восстановление настроек после перезапуска. Отдельная проба преднамеренно возвращает адрес, уже закреплённый за другим интерфейсом. Системный DNS должен сообщить `SERVFAIL`, а служба должна указать причину отказа.

При сбое окна в отчёт попадают последние обезличенные записи службы с этапом, индексом интерфейса и кодом ошибки. Диагностика хранится в памяти до следующего запуска маршрутизации. Отчёт и захваты сохраняются в `local/windows-stand/evidence/<RunId>/`.
