@echo off
setlocal
cd /d D:\
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64 > "C:\LAB_ONLY\candidate-isolation-20\setup-build.log" 2>&1
if errorlevel 1 exit /b 11
call "D:\BuildEnv\SetupVSEnv.cmd" > "C:\LAB_ONLY\candidate-isolation-20\setup-vs.log" 2>&1
if errorlevel 1 exit /b 12
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\KermariaVpnLab.vcxproj" /nologo /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off -getProperty:OutDir,IntDir,TargetName,TargetPath > "C:\LAB_ONLY\candidate-isolation-20\standard-Debug-properties.json" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\standard-Debug-properties.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\KermariaVpnLab.vcxproj" /nologo /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /t:Build /v:normal /bl:"C:\LAB_ONLY\candidate-isolation-20\standard-Debug.binlog" > "C:\LAB_ONLY\candidate-isolation-20\standard-Debug.log" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\standard-Debug.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\KermariaVpnLab.vcxproj" /nologo /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off -getProperty:OutDir,IntDir,TargetName,TargetPath > "C:\LAB_ONLY\candidate-isolation-20\standard-Release-properties.json" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\standard-Release-properties.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\KermariaVpnLab.vcxproj" /nologo /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /t:Build /v:normal /bl:"C:\LAB_ONLY\candidate-isolation-20\standard-Release.binlog" > "C:\LAB_ONLY\candidate-isolation-20\standard-Release.log" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\standard-Release.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\KermariaVpnLab.vcxproj" /nologo /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true -getProperty:OutDir,IntDir,TargetName,TargetPath > "C:\LAB_ONLY\candidate-isolation-20\candidate-Debug-properties.json" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\candidate-Debug-properties.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\KermariaVpnLab.vcxproj" /nologo /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /t:Build /v:normal /bl:"C:\LAB_ONLY\candidate-isolation-20\candidate-Debug.binlog" > "C:\LAB_ONLY\candidate-isolation-20\candidate-Debug.log" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\candidate-Debug.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\KermariaVpnLab.vcxproj" /nologo /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true -getProperty:OutDir,IntDir,TargetName,TargetPath > "C:\LAB_ONLY\candidate-isolation-20\candidate-Release-properties.json" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\candidate-Release-properties.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\KermariaVpnLab.vcxproj" /nologo /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /t:Build /v:normal /bl:"C:\LAB_ONLY\candidate-isolation-20\candidate-Release.binlog" > "C:\LAB_ONLY\candidate-isolation-20\candidate-Release.log" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\candidate-Release.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\KermariaVpnLab.vcxproj" /nologo /t:Build /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:OutDir=C:\LAB_ONLY\candidate-isolation-20\unsafe\ > "C:\LAB_ONLY\candidate-isolation-20\override.log" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\override.exitcode"
copy /y "C:\LAB_ONLY\candidate-isolation-20\source\windows\driver\package\KermariaVpnLab.inx" "C:\LAB_ONLY\candidate-isolation-20\KermariaVpnLab-standard.inf" >nul
"D:\Program Files\Windows Kits\10\Tools\10.0.26100.0\x64\InfVerif.exe" /w /v "C:\LAB_ONLY\candidate-isolation-20\KermariaVpnLab-standard.inf" > "C:\LAB_ONLY\candidate-isolation-20\InfVerif-w.log" 2>&1
echo %ERRORLEVEL% > "C:\LAB_ONLY\candidate-isolation-20\InfVerif-w.exitcode"
exit /b 0
