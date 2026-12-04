@echo off
REM Search for any existing MPPS* directories (may have spaces) in:
REM Each drive, Program Files, Program Files (x86)
REM Check it for an Mpps.exe and directories: Check, Drives, Database
REM Unpack the files into the equivalent OpenMPPS directories:
REM Check\* -> openmpps\checksum\dll
REM Drives\Ap*.Drv -> openmpps\cable\dll
REM Drives\* -> openmpps\ecu\dll
REM Database\* -> openmpps
REM Overwrite any existing files automatically
REM Also clone the Wal33D dtc-database (GitHub, MIT) into diagnostics\DtcCodes\dtc-database
REM for generic/manufacturer DTC descriptions (the Python drivers read its text files).

REM Re-launch ourselves once with stderr silenced, so benign Windows "Access is
REM denied" probing messages (empty card-reader roots, ACL'd folders) don't clutter
REM the output. Everything we actually report is written to stdout.
if not defined _OMPPS_QUIET (
    set "_OMPPS_QUIET=1"
    call "%~f0" %* 2>nul
    exit /b %errorlevel%
)

setlocal enabledelayedexpansion

REM openmpps root = folder this script lives in (no trailing backslash)
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "UNPACK=%ROOT%\utils\mpps_unpack.py"
if not exist "%UNPACK%" (
    echo ERROR: cannot find utils\mpps_unpack.py next to this script.
    exit /b 1
)

REM --- Require a 32-bit Python 3, located via the system 'py' launcher ---
REM (system-agnostic: no hard-coded interpreter path; must be the x86 build)
set "PY="
py -3-32 -c "import struct,sys; sys.exit(0 if struct.calcsize('P')*8==32 else 1)" >nul 2>&1
if not errorlevel 1 set "PY=py -3-32"
if not defined PY (
    echo ERROR: A 32-bit Python 3 installation was not found.
    echo        OpenMPPS loads 32-bit x86 DLLs, so it needs the x86 build of Python 3.
    echo        Install 32-bit Python 3 and make sure the launcher can select it:  py -3-32
    exit /b 1
)
echo Using 32-bit Python:  %PY%

REM upx is needed to unpack the Check*.dll checksum modules; warn but continue.
where upx >nul 2>&1 || echo WARNING: 'upx' not on PATH - checksum modules will not unpack ^(winget install -e --id UPX.UPX^).

REM --- Find the MPPS V18 installation (first match wins) ---
REM A path given on the command line bypasses the search; its folder name must start with MPPS.
set "SRC="
if not "%~1"=="" (
    set "SRC=%~f1"
    if "!SRC:~-1!"=="\" set "SRC=!SRC:~0,-1!"
    for %%A in ("!SRC!") do set "LEAF=%%~nxA"
    if /i not "!LEAF:~0,4!"=="MPPS" (
        echo ERROR: "%~1" is not an MPPS* folder ^(the folder name must start with MPPS^).
        exit /b 1
    )
)
if not defined SRC call :findmpps
if not defined SRC (
    echo ERROR: No MPPS installation found.
    echo        Looked for an MPPS* folder containing Mpps.exe and Check\ Drives\ Database\
    echo        under Program Files, Program Files ^(x86^) and every drive root.
    exit /b 1
)
echo Found MPPS installation:  %SRC%

REM --- Prepare the OpenMPPS target directories ---
set "D_CHECKSUM=%ROOT%\checksum\dll"
set "D_CABLE=%ROOT%\cable\dll"
set "D_ECU=%ROOT%\ecu\dll"
for %%T in ("%D_CHECKSUM%" "%D_CABLE%" "%D_ECU%") do if not exist "%%~T" md "%%~T"

REM --- Unpack (mpps_unpack overwrites existing output automatically) ---
echo.
echo Unpacking checksum modules  ->  checksum\dll
%PY% "%UNPACK%" "%SRC%\Check" -o "%D_CHECKSUM%"

echo.
echo Unpacking cable drivers     ->  cable\dll
for %%F in ("%SRC%\Drives\Ap*.Drv") do %PY% "%UNPACK%" "%%~fF" -o "%D_CABLE%"

echo.
echo Unpacking ECU drivers       ->  ecu\dll
%PY% "%UNPACK%" "%SRC%\Drives" -o "%D_ECU%" --exclude "Ap*.Drv"

echo.
echo Unpacking database          ->  openmpps
%PY% "%UNPACK%" "%SRC%\Database" -o "%ROOT%"

REM DTC description files. The drivers look for <folder of Mpps.exe>\DtcCodes\*.ini
REM (Generic.ini, DDE5.ini); the loader copies these next to our Mpps.exe at run time.
echo.
echo Copying DTC descriptions    ->  diagnostics\DtcCodes
set "D_DTC=%ROOT%\diagnostics\DtcCodes"
if exist "%SRC%\DtcCodes\" (
    if not exist "%D_DTC%" md "%D_DTC%"
    copy /y "%SRC%\DtcCodes\*.ini" "%D_DTC%\" >nul && echo   done.
) else (
    echo WARNING: no DtcCodes folder in the MPPS installation - DTCs will show without descriptions.
)

REM DTC code descriptions from the Wal33D dtc-database (MIT), pinned as a git submodule
REM at diagnostics\DtcCodes\dtc-database (see .gitmodules). A plain 'git clone' of openmpps leaves
REM it empty, so initialise/update it here; the Python drivers use its client + SQLite db.
REM Optional: skipped with a warning if git is missing (DTCs then show without descriptions).
echo.
echo Updating DTC code submodule -^>  diagnostics\DtcCodes\dtc-database
where git >nul 2>&1
if errorlevel 1 (
    echo WARNING: 'git' not on PATH - skipping DTC database submodule ^(DTC descriptions^).
) else (
    git -C "%ROOT%" submodule update --init --recursive diagnostics/DtcCodes/dtc-database && echo   done. || echo WARNING: DTC database submodule init failed ^(network/git error^) - DTCs will show without descriptions.
)

REM Which UI options each ECU driver really uses (static scan of the unpacked
REM drivers); the UI greys out the ones a driver ignores.
echo.
echo Scanning driver options     ->  DataBase.json
%PY% "%ROOT%\utils\mpps_option_scan.py" "%D_ECU%" -o "%ROOT%\DataBase.json"

echo.
echo Setup complete.
endlocal
exit /b 0

REM ---------------------------------------------------------------------------
REM :findmpps  - look for an MPPS* install under Program Files, Program Files (x86)
REM              and every drive root. :check stops updating SRC after the first hit;
REM              any "Access is denied" from probing is swallowed by the top-of-script
REM              self-relaunch (stderr -> nul).
:findmpps
for /d %%M in ("%ProgramFiles%\MPPS*") do call :check "%%~fM"
for /d %%M in ("%ProgramFiles(x86)%\MPPS*") do call :check "%%~fM"
for %%D in (A B C D E F G H I J K L M N O P Q R S T U V W X Y Z) do (
    if defined SRC goto :eof
    if exist "%%D:\" for /d %%M in ("%%D:\MPPS*") do call :check "%%~fM"
)
goto :eof

REM :check "<dir>"  - set SRC to this folder if it is a valid MPPS install (has
REM                  Mpps.exe and the Check/Drives/Database folders) and none found yet.
:check
if defined SRC goto :eof
set "C=%~1"
if exist "%C%\Mpps.exe" if exist "%C%\Check\" if exist "%C%\Drives\" if exist "%C%\Database\" set "SRC=%C%"
goto :eof
