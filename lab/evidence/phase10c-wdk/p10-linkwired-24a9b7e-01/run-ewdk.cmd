@echo off
setlocal
cd /d "D:\"
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64 > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\setup-build-env.log" 2>&1
set "setup_build_rc=%ERRORLEVEL%"
echo %setup_build_rc% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\setup-build-env.exitcode"
if not "%setup_build_rc%"=="0" exit /b 11
call "D:\BuildEnv\SetupVSEnv.cmd" > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\setup-vs.log" 2>&1
set "setup_vs_rc=%ERRORLEVEL%"
echo %setup_vs_rc% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\setup-vs.exitcode"
if not "%setup_vs_rc%"=="0" exit /b 12
where cl > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\where-cl.txt" 2>&1
echo D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe> "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\msbuild-path.txt"
echo D:\Program Files\Windows Kits\10\Tools\10.0.26100.0\x64\InfVerif.exe> "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\infverif-path.txt"
cl /Bv > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\cl-version.txt" 2>&1
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" -version -nologo > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\msbuild-version.txt" 2>&1
echo WindowsSdkDir=%WindowsSdkDir% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\ewdk-environment.txt"
echo VCToolsVersion=%VCToolsVersion% >> "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\ewdk-environment.txt"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /bl:"C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\Debug.binlog" > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\Debug.log" 2>&1
set "debug_rc=%ERRORLEVEL%"
echo %debug_rc% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\Debug.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /bl:"C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\Release.binlog" > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\Release.log" 2>&1
set "release_rc=%ERRORLEVEL%"
echo %release_rc% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\Release.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /bl:"C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\candidate-Debug.binlog" > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\candidate-Debug.log" 2>&1
set "candidate_debug_rc=%ERRORLEVEL%"
echo %candidate_debug_rc% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\candidate-Debug.exitcode"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /bl:"C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\candidate-Release.binlog" > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\candidate-Release.log" 2>&1
set "candidate_release_rc=%ERRORLEVEL%"
echo %candidate_release_rc% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\candidate-Release.exitcode"
"D:\Program Files\Windows Kits\10\Tools\10.0.26100.0\x64\InfVerif.exe" /w /v "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\KermariaVpnLab-candidate.inf" > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\InfVerif-w.log" 2>&1
set "infverif_rc=%ERRORLEVEL%"
echo %infverif_rc% > "C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01\InfVerif-w.exitcode"
exit /b 0