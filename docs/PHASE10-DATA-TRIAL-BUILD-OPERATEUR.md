# Phase 10 ÔÇö build DATA_TRIAL WDK sous contr├┤le op├®rateur

## Objectif et limites
- Sur **KVP-WDK-BUILD-LAB uniquement** (VM UUID e44d8b9f-0649-47e4-be63-065f9a761631, vSwitch-KVP-WDK-LAB Private).
- Source exacte d├®j├á pr├®sente : commit 24a9b7edc05a940e98ee391de49fc18e88385564.
- Ne concerne que la construction Debug/Release non sign├®e, et jamais une installation, un chargement, une modification de Secure Boot ou Driver Verifier.
- Cette proc├®dure suppose que son ex├®cution est autoris├®e par les contr├┤les administratifs normaux ; ne pas affaiblir ni contourner une restriction de s├®curit├®.
- Lancer depuis la console autoris├®e de la VM WDK, **pas sur RDC-07, SRV-01 ou HOME.BZH**.

## Pr├®vol read-only : PowerShell dans la VM WDK
```powershell
$run = 'C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01'
$expected = '3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B'
$archive = 'C:\LAB_ONLY\LAB_ONLY-source-p10-linkwired-24a9b7e-01.zip'
$project = Join-Path $run 'source\windows\driver\KermariaVpnLab.vcxproj'
if (!(Test-Path $archive) -or !(Test-Path $project)) { throw 'Source WDK absente' }
if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne $expected) { throw 'Archive source incorrecte' }
if (Test-Path (Join-Path $run 'trial-Debug.exitcode')) { throw 'Essai trial existant : faire un inventaire' }
if (Test-Path (Join-Path $run 'trial-Release.exitcode')) { throw 'Essai trial existant : faire un inventaire' }
if (Test-Path (Join-Path $run 'source\windows\driver\LAB_ONLY_DATA_TRIAL')) { throw 'Sortie trial deja existante' }
'SOURCE_CONFIRMEE ; AUCUN PILOTE A INSTALLER'
```

## Construction WDK ÔÇö invite de commandes EWDK de la VM uniquement
Apr├¿s contr├┤le pr├®vol r├®ussi et autorisation effective :
```cmd
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64
if errorlevel 1 exit /b 11
call "D:\BuildEnv\SetupVSEnv.cmd"
if errorlevel 1 exit /b 12
set "ROOT=C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01"
set "PROJECT=%ROOT%\source\windows\driver\KermariaVpnLab.vcxproj"
set "MSBUILD=D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
"%MSBUILD%" "%PROJECT%" /m:2 /nologo /p:Platform=x64 /p:Configuration=Debug /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /bl:"%ROOT%\trial-Debug.binlog" > "%ROOT%\trial-Debug.log" 2>&1
echo %ERRORLEVEL% > "%ROOT%\trial-Debug.exitcode"
"%MSBUILD%" "%PROJECT%" /m:2 /nologo /p:Platform=x64 /p:Configuration=Release /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /bl:"%ROOT%\trial-Release.binlog" > "%ROOT%\trial-Release.log" 2>&1
echo %ERRORLEVEL% > "%ROOT%\trial-Release.exitcode"
```

**Arr├¬t imm├®diat de la proc├®dure en cas dÔÇÖerreur.** Ne pas utiliser un ancien SYS, m├¬me si les r├®sultats dÔÇÖun autre commit ont ├®t├® positifs. La compilation seule nÔÇÖautorise ni installation ni connexion NDIS.

## Validation apr├¿s build : PowerShell DANS KVP-WDK-BUILD-LAB
```powershell
$run = 'C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01'
foreach ($mode in @('Debug','Release')) {
    $rc = (Get-Content (Join-Path $run "trial-$mode.exitcode") -Raw).Trim()
    if ($rc -ne '0') { throw "Build DATA_TRIAL $mode en ├®chec (code $rc)" }
    $driver = Join-Path $run "source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\$mode\KermariaVpnLabDataTrial.sys"
    $pdb = [IO.Path]::ChangeExtension($driver, '.pdb')
    if (!(Test-Path $driver) -or !(Test-Path $pdb)) { throw "SYS/PDB DATA_TRIAL $mode absents" }
    Get-Item $driver, $pdb | Select-Object FullName,Length
    Get-FileHash $driver, $pdb -Algorithm SHA256
}
```

## Apr├¿s r├®ussite
- Conserver les deux fichiers `.exitcode`, les deux journaux `.log`, les deux `.binlog`, les fichiers SYS et PDB **dans la VM de build** ; relever chaque empreinte.
- V├®rifier l absence de signature, l int├®grit├® du code source et le mode `LAB_ONLY_DATA_TRIAL` ; enregistrer un manifeste de provenance avec le commit 24a9b7e, les commandes, les codes et les SHA.
- Ne copier aucun SYS vers les VM clients tant que `MiniportPause`, `MiniportHalt`, les worker RX/TX, la lib├®ration des NBL et le retour arri├¿re n ont pas ├®t├® valid├®s par la recette de laboratoire.
- Une preuve de transfert Ethernet n existe que lorsque la liaison miniport se d├®clare Connected **apr├¿s admission QUIC valide**, que des trames ARP et ICMP passent via les deux miniports, et que la communication IP de contr├┤le directe A/B reste impossible.
- Le m├®canisme actuel du pilote garde le lien `Disconnected`; compiler `DATA_TRIAL` sans impl├®menter et qualifier l activation du lien ne suffit donc pas.

## R├®f├®rences
- `docs/REPRISE_AGENT_PHASE10.md`
- `lab/evidence/phase10c-wdk/p10-linkwired-24a9b7e-01/README.md`
- Documentation Microsoft : https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause et https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsendnetbufferlistscomplete
