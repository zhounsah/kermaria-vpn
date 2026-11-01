@echo off
setlocal
cd /d D:\
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64 > "C:\LAB_ONLY\analysis-candidate-a0462a2\setup-build.log" 2>&1
if errorlevel 1 exit /b 11
call "D:\BuildEnv\SetupVSEnv.cmd" > "C:\LAB_ONLY\analysis-candidate-a0462a2\setup-vs.log" 2>&1
if errorlevel 1 exit /b 12
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\analysis-candidate-a0462a2\source\windows\driver\KermariaVpnLab.vcxproj" /t:Rebuild /m:2 /nologo /v:normal /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:RunCodeAnalysisOnce=True /p:CodeAnalysisRuleSet="D:\Program Files\Windows Kits\10\CodeAnalysis\DriverRecommendedRules.ruleset" /bl:"C:\LAB_ONLY\analysis-candidate-a0462a2\analysis.binlog" > "C:\LAB_ONLY\analysis-candidate-a0462a2\analysis.log" 2>&1
exit /b %ERRORLEVEL%