REM Move the repository to C:\Program Files
REM Create a shortcut to OpenMPPS.bat on the desktop
@echo off
setlocal

REM Two stages. We can't move the folder we're running from (Windows locks it as the
REM process working directory / open batch file), so stage 1 copies this script to
REM %TEMP% and relaunches that copy - elevated, since writing under Program Files needs
REM admin - and the temp copy does the move from outside the folder.
if /i "%~1"=="/do-move" goto :do_move

REM ---- stage 1: from the cloned repo ----
set "SRC=%~dp0"
if "%SRC:~-1%"=="\" set "SRC=%SRC:~0,-1%"
set "HELPER=%TEMP%\ompps_install.bat"
set "SRCFILE=%TEMP%\ompps_src.txt"
>"%SRCFILE%" echo %SRC%
copy /y "%~f0" "%HELPER%" >nul

REM Wait for the mover to finish (so the cd below sees the moved folder).
net session >nul 2>&1
if errorlevel 1 (
    echo Requesting administrator rights to install into "%ProgramFiles%"...
    powershell -NoProfile -Command "Start-Process -Verb RunAs -Wait -FilePath '%HELPER%' -ArgumentList '/do-move'"
) else (
    start /wait "OpenMPPS Install" "%HELPER%" /do-move
)
endlocal

REM Land this CMD window in the installed folder, so the user can run Setup.bat next
REM without cd-ing there (and because their old working dir - the clone - just moved).
if exist "%ProgramFiles%\openmpps\OpenMPPS.bat" cd /d "%ProgramFiles%\openmpps"
exit /b

REM ---- stage 2: elevated temp copy; moves SRC (read from the temp file) to DEST ----
:do_move
set "SRCFILE=%TEMP%\ompps_src.txt"
set /p SRC=<"%SRCFILE%"
del "%SRCFILE%" 2>nul
set "DEST=%ProgramFiles%\openmpps"

echo Moving OpenMPPS
echo   from: %SRC%
echo   to:   %DEST%
echo.

if /i "%SRC%"=="%DEST%" (
    echo Already located at "%DEST%" - nothing to move.
    goto :shortcut
)
if not exist "%SRC%\" (
    echo ERROR: source "%SRC%" not found.
    pause & exit /b 1
)
if exist "%DEST%\" (
    echo ERROR: "%DEST%" already exists. Remove it first, then re-run.
    pause & exit /b 1
)

REM Same-volume move = fast rename and keeps everything, incl. the .git folder.
move "%SRC%" "%DEST%" >nul
if errorlevel 1 (
    echo ERROR: move to "%DEST%" failed.
    pause & exit /b 1
)

:shortcut
set "LNK=%USERPROFILE%\Desktop\OpenMPPS.lnk"
powershell -NoProfile -Command "$w=New-Object -ComObject WScript.Shell; $s=$w.CreateShortcut('%LNK%'); $s.TargetPath='%DEST%\OpenMPPS.bat'; $s.WorkingDirectory='%DEST%'; $s.IconLocation='%SystemRoot%\System32\shell32.dll,15'; $s.Description='Open MPPS - CAN/KLine ECU Reprogramming'; $s.Save()"
if exist "%LNK%" (echo Created desktop shortcut: %LNK%) else (echo WARNING: could not create the desktop shortcut.)

echo.
echo Install complete. Now run Setup.bat from "%DEST%" to unpack your MPPS V18 installation.
echo.
pause
endlocal
exit /b 0
