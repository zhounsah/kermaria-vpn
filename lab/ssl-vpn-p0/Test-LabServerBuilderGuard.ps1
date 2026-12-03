$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$branch=(& git -C $root branch --show-current).Trim()
$head=(& git -C $root rev-parse HEAD).Trim()
if($branch -cne 'qualification/ssl-vpn-final' -or $head -cnotmatch '^[0-9a-f]{40}$'){throw 'Fixture requires SSL qualification branch.'}
$builder=Join-Path $root 'server/production-edition/msi/Build-Msi.ps1'
$unused=Join-Path $root ('.tmp/ssl-server-guard-never-create-'+[guid]::NewGuid().ToString('N'))
$common=@{Bundle='unreachable';ExpectedBundleSha256=('0'*64);ExpectedPayloadCommit=('0'*40);CertificatePath='unreachable';
 WireGuardSdkDirectory='unreachable';SiteIpsecRuntimeDirectory='unreachable';SiteIpsecRuntimeSha256=@{};
 WorkDirectory=$unused;WixExe='unreachable'}
function MustRefuse([hashtable]$Arguments,[string]$Message){
 $caught=$null;try{& $builder @Arguments}catch{$caught=$_.Exception.Message}
 if($null -eq $caught -or $caught -cnotmatch $Message){throw "Unexpected guard result: $caught"}
 if(Test-Path -LiteralPath $unused){throw 'Guard created a work directory.'}
}
MustRefuse $common '^Main required$'
$lab=$common.Clone();$lab.LabSsl=$true;$lab.Publish=$true;$lab.ProductVersion='1.0.55';$lab.SourceCommit=$head;$lab.LabBuildId='ssl-guard-01'
MustRefuse $lab '^SSL server LAB mode refused\.$'
$lab.Publish=$false;$lab.ProductVersion='1.0.56'
MustRefuse $lab '^SSL server LAB mode refused\.$'
$lab.ProductVersion='1.0.55';$lab.SourceCommit='a'*40
if($head -cne $lab.SourceCommit){MustRefuse $lab '^SSL server LAB mode refused\.$'}
'PASS actual builder refuses official non-main, LAB publication, version and SHA before work creation; no build'
