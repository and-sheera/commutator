@echo off
setlocal
set "WORKOPT="
set "WATCHOPT="
set "MAPOPT="
chcp 65001 >nul
set "NODE=%LOCALAPPDATA%\Author Software\nvm\installs\v24.21.0\node.exe"
if not exist "%NODE%" set "NODE=node.exe"
if not exist "%~dp0..\..\local\overnight\sites.json" goto missing
echo Коммутатор   /   Проверка на 8 часов
echo Подключите питание и VPN. На время теста будет запрошен запрет автосна.
echo Остановка через Ctrl+C. Не закрывайте крышку ноутбука.
echo Сайты берутся из local\overnight\sites.json. Браузер работает без входа в аккаунт.
echo Для проверки витрин может открыться отдельное временное окно браузера.
echo.
echo Служба может выбрать для рабочего сайта другое направление по имени.
echo Правила IP могут изменить выход. На запросе возможен выход за пределы Работы.
choice /C YN /M "Разрешить открытие таких рабочих страниц"
if errorlevel 3 goto end
if errorlevel 2 goto traffic
if not errorlevel 1 goto end
set "WORKOPT=--allow-work-mismatch"
:traffic
echo.
echo Для наблюдения маршрутов служба временно записывает соединения компьютера в памяти.
choice /C YN /M "Включать сбор на время теста, если он выключен"
if errorlevel 3 goto end
if errorlevel 2 goto map
if not errorlevel 1 goto end
set "WATCHOPT=--watch"
:map
echo.
echo Карта IP содержит домены тестовых страниц, их ресурсов и адреса назначений.
choice /C YN /M "Сохранить отдельную локальную карту IP с реальными именами"
if errorlevel 3 goto end
if errorlevel 2 goto start
if not errorlevel 1 goto end
set "MAPOPT=--local-addresses"
:start
echo.
"%NODE%" "%~dp0run.cjs" night %WORKOPT% %WATCHOPT% %MAPOPT%
if errorlevel 1 echo Проверьте сообщения выше и состояние записи в разделе «Трафик».
goto end
:missing
echo Нет local\overnight\sites.json. Смотрите README.md рядом с этим файлом.
:end
pause
