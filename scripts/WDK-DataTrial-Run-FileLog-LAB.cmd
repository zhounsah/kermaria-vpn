@echo off
rem LAB_ONLY: run inside authorized WDK VM only; no signing or driver installation.
rem Requires a NEW, already verified source extraction rooted under C:\LAB_ONLY.
setlocal EnableExtensions DisableDelayedExpansion
if "%~1"=="" exit /b 60
set "ROOT=%~f1"
if /i not "%ROOT:~0,12%"=="C:\LAB_ONLY\" exit /b 61
set "PROJECT=%ROOT%\source\windows\driver\KermariaVpnLab.vcxproj"
set "MSBUILD=D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
if not exist "%PROJECT%" exit /b 62
if not exist "%MSBUILD%" exit /b 63
if exist "%ROOT%\trial-Debug.log" exit /b 64
if exist "%ROOT%\trial-Debug.binlog" exit /b 65
if exist "%ROOT%\trial-Debug.exitcode" exit /b 66
if exist "%ROOT%\trial-Release.log" exit /b 67
if exist "%ROOT%\trial-Release.binlog" exit /b 68
if exist "%ROOT%\trial-Release.exitcode" exit /b 69
if exist "%ROOT%\source\windows\driver\LAB_ONLY_DATA_TRIAL" exit /b 70
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64 > "%ROOT%\trial-setup.log" 2>&1
set "RC=%ERRORLEVEL%"
> "%ROOT%\trial-setup-build.exitcode" echo(%RC%
if not "%RC%"=="0" exit /b 11
call "D:\BuildEnv\SetupVSEnv.cmd" >> "%ROOT%\trial-setup.log" 2>&1
set "RC=%ERRORLEVEL%"
> "%ROOT%\trial-setup-vs.exitcode" echo(%RC%
if not "%RC%"=="0" exit /b 12
rem Single MSBuild node and no node reuse reduce contention; they do not prove the earlier lock cause.
"%MSBUILD%" "%PROJECT%" /m:1 /nr:false /nologo /p:Platform=x64 /p:Configuration=Debug /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /bl:"%ROOT%\trial-Debug.binlog" /noconlog /flp:"LogFile=%ROOT%\trial-Debug.log;Verbosity=normal"
set "RC=%ERRORLEVEL%"
> "%ROOT%\trial-Debug.exitcode" echo(%RC%
if not "%RC%"=="0" exit /b 21
if not exist "%ROOT%\trial-Debug.log" exit /b 22
if not exist "%ROOT%\trial-Debug.binlog" exit /b 23
for %%F in ("%ROOT%\trial-Debug.log" "%ROOT%\trial-Debug.binlog") do if %%~zF LEQ 0 exit /b 24
if not exist "%ROOT%\source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\Debug\KermariaVpnLabDataTrial.sys" exit /b 25
if not exist "%ROOT%\source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\Debug\KermariaVpnLabDataTrial.pdb" exit /b 26
"%MSBUILD%" "%PROJECT%" /m:1 /nr:false /nologo /p:Platform=x64 /p:Configuration=Release /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /bl:"%ROOT%\trial-Release.binlog" /noconlog /flp:"LogFile=%ROOT%\trial-Release.log;Verbosity=normal"
set "RC=%ERRORLEVEL%"
> "%ROOT%\trial-Release.exitcode" echo(%RC%
if not "%RC%"=="0" exit /b 31
if not exist "%ROOT%\trial-Release.log" exit /b 32
if not exist "%ROOT%\trial-Release.binlog" exit /b 33
for %%F in ("%ROOT%\trial-Release.log" "%ROOT%\trial-Release.binlog") do if %%~zF LEQ 0 exit /b 34
if not exist "%ROOT%\source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\Release\KermariaVpnLabDataTrial.sys" exit /b 35
if not exist "%ROOT%\source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\Release\KermariaVpnLabDataTrial.pdb" exit /b 36
exit /b 0
