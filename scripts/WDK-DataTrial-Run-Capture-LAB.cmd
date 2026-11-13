@echo off
rem LAB_ONLY: one DATA_TRIAL configuration, console captured by the caller.
rem No signing, installation, or driver loading.
setlocal EnableExtensions DisableDelayedExpansion
if "%~1"=="" exit /b 60
if "%~2"=="Debug" goto valid_config
if "%~2"=="Release" goto valid_config
exit /b 61
:valid_config
set "ROOT=%~f1"
set "CONFIG=%~2"
if /i not "%ROOT:~0,12%"=="C:\LAB_ONLY\" exit /b 62
set "PROJECT=%ROOT%\source\windows\driver\KermariaVpnLab.vcxproj"
set "MSBUILD=D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
if not exist "%PROJECT%" exit /b 63
if not exist "%MSBUILD%" exit /b 64
if exist "%ROOT%\trial-%CONFIG%.binlog" exit /b 65
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" exit /b 11
call "D:\BuildEnv\SetupVSEnv.cmd"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" exit /b 12
"%MSBUILD%" "%PROJECT%" /m:1 /nr:false /nologo /p:Platform=x64 /p:Configuration=%CONFIG% /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /bl:"%ROOT%\trial-%CONFIG%.binlog"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" exit /b %RC%
if not exist "%ROOT%\source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\%CONFIG%\KermariaVpnLabDataTrial.sys" exit /b 25
if not exist "%ROOT%\source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\%CONFIG%\KermariaVpnLabDataTrial.pdb" exit /b 26
exit /b 0
