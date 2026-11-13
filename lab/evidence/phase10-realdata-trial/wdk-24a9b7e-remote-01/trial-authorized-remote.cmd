@echo off
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64 > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\trial-setup.log" 2>&1
if errorlevel 1 exit /b 11
call "D:\BuildEnv\SetupVSEnv.cmd" >> "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\trial-setup.log" 2>&1
if errorlevel 1 exit /b 12
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Platform=x64 /p:Configuration=Debug /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /bl:"C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\trial-Debug.binlog" > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\trial-Debug.log" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\trial-Debug.exitcode"
if errorlevel 1 exit /b 21
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Platform=x64 /p:Configuration=Release /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /bl:"C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\trial-Release.binlog" > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\trial-Release.log" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\trial-Release.exitcode"
if errorlevel 1 exit /b 22
exit /b 0
