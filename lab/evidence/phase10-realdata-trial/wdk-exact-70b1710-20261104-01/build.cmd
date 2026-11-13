@echo off
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64 > "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\setup-build.log" 2>&1
set "rc=%ERRORLEVEL%"
> "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\setup-build.exitcode" echo %rc%
if not "%rc%"=="0" exit /b %rc%
call "D:\BuildEnv\SetupVSEnv.cmd" > "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\setup-vs.log" 2>&1
set "rc=%ERRORLEVEL%"
> "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\setup-vs.exitcode" echo %rc%
if not "%rc%"=="0" exit /b %rc%
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Platform=x64 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /p:Configuration=Debug /bl:"C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\Debug.binlog" > "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\Debug.log" 2>&1
set "rc=%ERRORLEVEL%"
> "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\Debug.exitcode" echo %rc%
if not "%rc%"=="0" exit /b %rc%
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Platform=x64 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /p:Configuration=Release /bl:"C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\Release.binlog" > "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\Release.log" 2>&1
set "rc=%ERRORLEVEL%"
> "C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\Release.exitcode" echo %rc%
if not "%rc%"=="0" exit /b %rc%
exit /b 0