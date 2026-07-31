@echo off
setlocal EnableExtensions

set "LANRECON_VERSION=0.8.0"
set "LANRECON_ROOT=%~dp0"
set "LANRECON_PYTHON="
set "LANRECON_PYTHON_ARGS="
color 0B

call :find_python
if not defined LANRECON_PYTHON (
  color 0C
  echo.
  echo [ERROR] Python 3.10 or newer was not found.
  echo Install Python from https://www.python.org/downloads/windows/
  echo Then run: python -m venv .venv
  echo           .venv\Scripts\python.exe -m pip install -e .
  exit /b 1
)

if not "%~1"=="" (
  call :run %*
  exit /b %ERRORLEVEL%
)

:menu
color 0B
cls
echo ================================================================
echo                 LANRecon Pro v%LANRECON_VERSION%
echo       Authorized LAN Inventory and Defensive Risk Mapping
echo ================================================================
echo.
echo  [1] Guided inspection
echo      Choose endpoint or subnet; LANRecon asks before using Nmap.
echo.
echo  [2] This Windows endpoint - no Nmap
echo      Local services, firewall, DNS, routes, and platform profile.
echo.
echo  [3] Local subnet ARP/MAC map - no Nmap
echo      Bounded discovery, neighbor cache, vendors, and HTML graph.
echo.
echo  [4] Advanced subnet assessment
echo      OS fingerprinting, traceroute, web checks, and share discovery.
echo      LANRecon will ask for Nmap permission before it starts.
echo.
echo  [5] Inspect one private device
echo      Detailed services, OS category, route, shares, and risks.
echo.
echo  [6] Show command-line help
echo.
echo  [7] Passive monitor - no active scanning
echo      Explicitly select an adapter; metadata-only analysis for 60 seconds.
echo      Requires optional Scapy plus Npcap. Promiscuous mode stays off.
echo.
echo  [8] List capture interfaces
echo.
echo  [9] Authorized ARP assessment - validation-only dry run
echo      Active MITM planning workflow; requires exact authorization confirmation.
echo      It never downloads or starts arpspoof in this dry-run option.
echo.
echo  [10] Authorized ARP assessment - active, bounded run
echo       Uses the explicit Windows provider. Prompts for one target, gateway, interface, duration,
echo       authorization reference, five acknowledgements, and the exact phrase.
echo.
echo  [11] ARP restoration-only recovery
echo       Uses saved recovery state and never starts a spoofing process.
echo  [0] Exit
echo.
set "LANRECON_CHOICE="
set /p "LANRECON_CHOICE=Select an option: "

if "%LANRECON_CHOICE%"=="1" call :run --auto
if "%LANRECON_CHOICE%"=="2" call :run --auto --scope endpoint --no-nmap
if "%LANRECON_CHOICE%"=="3" call :run --auto --scope subnet --no-nmap --graph
if "%LANRECON_CHOICE%"=="4" call :run --auto --scope subnet --top-ports 200 --os-detect --trace-routes --share-enum --web-check --graph
if "%LANRECON_CHOICE%"=="5" call :inspect_device
if "%LANRECON_CHOICE%"=="6" call :run --help
if "%LANRECON_CHOICE%"=="7" call :run --sniff-only --live-dashboard --graph
if "%LANRECON_CHOICE%"=="8" call :run --list-interfaces
if "%LANRECON_CHOICE%"=="9" call :run --authorized-arp-assessment --arp-dry-run
if "%LANRECON_CHOICE%"=="10" call :run --authorized-arp-assessment
if "%LANRECON_CHOICE%"=="11" call :run --arp-restore-only
if "%LANRECON_CHOICE%"=="0" exit /b 0

echo.
pause
goto :menu

:inspect_device
set "LANRECON_TARGET="
set /p "LANRECON_TARGET=Private device IP: "
if not defined LANRECON_TARGET (
  echo [ERROR] No device IP was entered.
  exit /b 2
)
call :run --inspect "%LANRECON_TARGET%" --top-ports 200 --os-detect --trace-routes --share-enum --web-check --graph
exit /b %ERRORLEVEL%

:find_python
if exist "%LANRECON_ROOT%.venv\Scripts\python.exe" (
  "%LANRECON_ROOT%.venv\Scripts\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info[:2] in [(3, n) for n in range(10, 100)] else 1)" >nul 2>&1
  if not errorlevel 1 (
    set "LANRECON_PYTHON=%LANRECON_ROOT%.venv\Scripts\python.exe"
    exit /b 0
  )
)

where py >nul 2>&1
if not errorlevel 1 (
  py -3 -c "import sys; raise SystemExit(0 if sys.version_info[:2] in [(3, n) for n in range(10, 100)] else 1)" >nul 2>&1
  if not errorlevel 1 (
    set "LANRECON_PYTHON=py"
    set "LANRECON_PYTHON_ARGS=-3"
    exit /b 0
  )
)

where python >nul 2>&1
if not errorlevel 1 (
  python -c "import sys; raise SystemExit(0 if sys.version_info[:2] in [(3, n) for n in range(10, 100)] else 1)" >nul 2>&1
  if not errorlevel 1 (
    set "LANRECON_PYTHON=python"
    exit /b 0
  )
)
exit /b 1

:run
color 07
echo.
echo [LANRecon Pro v%LANRECON_VERSION%]
echo Runtime: %LANRECON_PYTHON% %LANRECON_PYTHON_ARGS%
echo.
"%LANRECON_PYTHON%" %LANRECON_PYTHON_ARGS% -m lanrecon_pro --output-dir "%LANRECON_ROOT%reports" %*
set "LANRECON_EXIT=%ERRORLEVEL%"
if not "%LANRECON_EXIT%"=="0" color 0C
exit /b %LANRECON_EXIT%
