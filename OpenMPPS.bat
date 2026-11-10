@echo off
REM Execute OpenMPPS
pushd "%~dp0.."
py -3-32 -m openmpps.ui.host_ui
popd
