@echo off
setlocal EnableExtensions

set "LANRECON_VERSION=0.4.0"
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
"%LANRECON_PYTHON%" %LANRECON_PYTHON_ARGS% -m lanrecon_pro %*
set "LANRECON_EXIT=%ERRORLEVEL%"
if not "%LANRECON_EXIT%"=="0" color 0C
exit /b %LANRECON_EXIT%
