$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if((& git -C $root branch --show-current).Trim() -cne 'main'){throw 'Run merged mode guards from main.'}
$builder=Join-Path $root 'server/production-edition/msi/Build-Msi.ps1'
$unused=Join-Path $root ('.codex/builds/merged-mode-never-create-'+[guid]::NewGuid().ToString('N'))
$base=@{Bundle='unreachable';ExpectedBundleSha256=('0'*64);ExpectedPayloadCommit=('0'*40);
 CertificatePath='unreachable';WireGuardSdkDirectory='unreachable';SiteIpsecRuntimeDirectory='unreachable';
 SiteIpsecRuntimeSha256=@{};WorkDirectory=$unused;WixExe='unreachable'}
function RefusedBeforeInputs([hashtable]$options,[string]$expected){
 $message=$null
 try{& $builder @options}catch{$message=$_.Exception.Message}
 if($null -eq $message -or $message -cnotmatch $expected){throw "Unexpected mode refusal: $message"}
 if(Test-Path -LiteralPath $unused){throw 'A refused mode created its output directory.'}
}
$both=$base.Clone();$both.LabSsl=$true;$both.LabIpsec=$true
RefusedBeforeInputs $both '^Choose exactly one LAB purpose\.$'
$ssl=$base.Clone();$ssl.LabSsl=$true;$ssl.SourceCommit=('0'*40);$ssl.ProductVersion='1.0.55';$ssl.LabBuildId='ssl-merged-mode-01'
RefusedBeforeInputs $ssl '^SSL server LAB mode refused\.$'
$ipsec=$base.Clone();$ipsec.LabIpsec=$true;$ipsec.ProductVersion='1.0.61';$ipsec.LabBuildId='ipsec-merged-mode-01'
RefusedBeforeInputs $ipsec '^IPsec LAB requires its dedicated branch'
$official=$base.Clone();$official.LabBuildId='ipsec-merged-mode-01'
RefusedBeforeInputs $official '^Main required$'
'PASS merged main refuses mixed LAB purposes, branch misuse and undeclared LAB output before any input or output access'
