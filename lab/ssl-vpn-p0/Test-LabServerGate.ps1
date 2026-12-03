$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'LabServerGate.ps1')
function MustRefuse([scriptblock]$Action) { $rejected=$false; try { & $Action } catch { $rejected=$true }; if(-not $rejected){throw 'Expected refusal did not occur.'} }
$sha='a'*40
Assert-LabServerMode 'main' $false $false '1.0.11' '' $sha ''
MustRefuse { Assert-LabServerMode 'qualification/ssl-vpn-final' $false $false '1.0.55' '' $sha '' }
Assert-LabServerMode 'qualification/ssl-vpn-final' $true $false '1.0.55' $sha $sha 'ssl-fixture-01'
MustRefuse { Assert-LabServerMode 'main' $true $false '1.0.55' $sha $sha 'ssl-fixture-01' }
MustRefuse { Assert-LabServerMode 'qualification/ssl-vpn-final' $true $true '1.0.55' $sha $sha 'ssl-fixture-01' }
MustRefuse { Assert-LabServerMode 'qualification/ssl-vpn-final' $true $false '1.0.56' $sha $sha 'ssl-fixture-01' }
MustRefuse { Assert-LabServerMode 'qualification/ssl-vpn-final' $true $false '1.0.55' $sha ('b'*40) 'ssl-fixture-01' }
MustRefuse { Assert-LabServerMode 'qualification/ssl-vpn-final' $true $false '1.0.55' $sha $sha '../bad' }
MustRefuse { Assert-LabServerMode 'main' $false $false '1.0.11' $sha $sha '' }
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$id='ssl-test-'+[guid]::NewGuid().ToString('N')
$valid=Join-Path $root ".codex/builds/ssl-vpn-server/$id"
if((Assert-LabServerWorkPath $root $valid $id) -ine [IO.Path]::GetFullPath($valid)){throw 'LAB path mismatch'}
MustRefuse { Assert-LabServerWorkPath $root (Join-Path $root '.codex/builds/outside') $id }
MustRefuse { Assert-LabServerWorkPath $root (Join-Path $root 'Releases/Serveur') $id }
$target=Assert-LabServerReleasePath $root $id $false
$pending=Assert-LabServerReleasePath $root $id $true
if($target -ceq $pending -or -not $pending.EndsWith('.pending')){throw 'Release staging path mismatch.'}
MustRefuse { Assert-LabServerReleasePath $root '../escape' $false }
$fixtureRoot=Join-Path $root ('.tmp/ssl-server-release-gate-'+[guid]::NewGuid().ToString('N'))
$existing=Join-Path $fixtureRoot "Releases/Serveur/1.0.55/LAB_ONLY/$id"
[void][IO.Directory]::CreateDirectory($existing)
MustRefuse { Assert-LabServerReleasePath $fixtureRoot $id $false }
$pendingExisting=$existing+'.pending';[void][IO.Directory]::CreateDirectory($pendingExisting)
MustRefuse { Assert-LabServerReleasePath $fixtureRoot $id $true }
MustRefuse { [IO.Directory]::Move($pendingExisting,$existing) }
if(-not (Test-Path -LiteralPath $existing) -or -not (Test-Path -LiteralPath $pendingExisting)){throw 'Existing delivery fixtures were changed.'}
$copySource=Join-Path $fixtureRoot 'source.bin';$copyDestination=Join-Path $fixtureRoot 'copy.bin'
[IO.File]::WriteAllText($copySource,'LAB fixture bytes')
$copyHash=Copy-LabServerFile $copySource $copyDestination
if($copyHash -cne (Get-FileHash -LiteralPath $copySource).Hash -or $copyHash -cne (Get-FileHash -LiteralPath $copyDestination).Hash){throw 'Fixture copy mismatch.'}
MustRefuse { Copy-LabServerFile $copySource $copyDestination }
if((Get-FileHash -LiteralPath $copyDestination).Hash -cne $copyHash){throw 'Existing fixture was overwritten.'}
$deliveryId='ssl-proof-'+[guid]::NewGuid().ToString('N')
$delivery=Assert-LabServerReleasePath $fixtureRoot $deliveryId $false
$staging=Assert-LabServerReleasePath $fixtureRoot $deliveryId $true
[void](New-Item -ItemType Directory -Path $staging -ErrorAction Stop)
$stagedHash=Copy-LabServerFile $copySource (Join-Path $staging 'proof.bin')
[IO.Directory]::Move($staging,$delivery)
if((Get-FileHash -LiteralPath (Join-Path $delivery 'proof.bin')).Hash -cne $stagedHash){throw 'Renamed fixture hash mismatch.'}
MustRefuse {Assert-LabServerReleasePath $fixtureRoot $deliveryId $false}
$expectedCopy=@{'first'= ('A'*64);'second'= ('B'*64)}
Assert-LabServerDeliveryHashes $expectedCopy $expectedCopy.Clone()
$wrongCopy=$expectedCopy.Clone();$wrongCopy.first='B'*64;$wrongCopy.second='A'*64
MustRefuse {Assert-LabServerDeliveryHashes $expectedCopy $wrongCopy}
$wrongCopy=$expectedCopy.Clone();[void]$wrongCopy.Remove('second');MustRefuse {Assert-LabServerDeliveryHashes $expectedCopy $wrongCopy}
$wrongCopy=$expectedCopy.Clone();$wrongCopy.extra='C'*64;MustRefuse {Assert-LabServerDeliveryHashes $expectedCopy $wrongCopy}
Assert-LabServerInputPath (Join-Path $root 'server/production-edition/msi/Package.wxs') $false
Assert-LabServerInputPath (Join-Path $root 'server/production-edition/msi') $true
MustRefuse { Assert-LabServerInputPath 'relative-input' $false }
MustRefuse { Assert-LabServerInputPath (Join-Path $root 'server/production-edition/msi/Package.wxs') $true }
$ui=Join-Path $env:USERPROFILE '.wix/extensions/WixToolset.UI.wixext/5.0.2/wixext5/WixToolset.UI.wixext.dll'
$util=Join-Path $env:USERPROFILE '.wix/extensions/WixToolset.Util.wixext/5.0.2/wixext5/WixToolset.Util.wixext.dll'
Assert-LabServerWixExtension $ui '5CE7F958B6A2B57BCB98C19615C5A3DA46976A6E78A6AF055FDEF99E9E9E8F06'
Assert-LabServerWixExtension $util 'C76CD00E8800CF785FF3CFFD2ED3475915B487C7A3D441A266175CDC326912EB'
MustRefuse {Assert-LabServerWixExtension $ui ('0'*64)}
MustRefuse {Assert-LabServerWixExtension $util '5CE7F958B6A2B57BCB98C19615C5A3DA46976A6E78A6AF055FDEF99E9E9E8F06'}
Assert-LabServerSigner 'Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034' '77931DA59EA5084AA8538C084B816C2CBFEEA034'
MustRefuse {Assert-LabServerSigner 'Cert:\CurrentUser\Root\77931DA59EA5084AA8538C084B816C2CBFEEA034' '77931DA59EA5084AA8538C084B816C2CBFEEA034'}
MustRefuse {Assert-LabServerSigner 'Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034' ('0'*40)}
$tool=Join-Path $env:USERPROFILE 'Documents/Dev/Kermaria VPN/.codex/native-engine-20261117/l2-driver/package/signtool.exe'
Assert-LabServerSignTool $tool
MustRefuse {Assert-LabServerSignTool $ui}
$bundle='BA9F85C326EFCB5234D0AF3BE11AD82068CFC0CF27909E1D564A54C3E25F1F06'
$base='618d912a13cdcc016d5f0debfa2594676d47d25e'
$publisher='C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4'
Assert-LabServerBundlePins $bundle $base $publisher
MustRefuse {Assert-LabServerBundlePins ('0'*64) $base $publisher}
MustRefuse {Assert-LabServerBundlePins $bundle ('a'*40) $publisher}
MustRefuse {Assert-LabServerBundlePins $bundle $base ('0'*64)}
$pins=@{'Kermaria.SiteIpsec.exe'='72B9C55548FDFBC96E9AEF2FE89919D64B405A10308AA438A5AE06D9652E132C';
 'swanctl.exe'='FBCEAF5F6138C6CAA2D59FDFE6BB4822F14CCD629689687BC39333C1736B883A';
 'libcrypto-4-x64.dll'='FF5BD426835ACF70A03E6FD8BB51B60441806BF228DE608CAF4355B57F0C2340';
 'COPYING-strongSwan'='8177F97513213526DF2CF6184D8FF986C675AFB514D4E68A404010521B880643';
 'LICENSE-OpenSSL'='7D5450CB2D142651B8AFA315B5F238EFC805DAD827D91BA367D8516BC9D49E7A'}
Assert-LabServerIpsecPins $pins
foreach($name in @($pins.Keys)){$bad=$pins.Clone();$bad[$name]='0'*64;MustRefuse {Assert-LabServerIpsecPins $bad}}
$bad=$pins.Clone();[void]$bad.Remove('swanctl.exe');MustRefuse {Assert-LabServerIpsecPins $bad}
$bad=$pins.Clone();$bad['extra']='0'*64;MustRefuse {Assert-LabServerIpsecPins $bad}
$proof=@{deliveryScope='LAB_SSL_ONLY_NOT_PUBLISHED';labOnly=$true;publicationPerformed=$false;officialPublicationPerformed=$false;productVersion='1.0.55';
 sourceCommit=$sha;sourceBranch='qualification/ssl-vpn-final';labBuildId=$id;signerThumbprint=('A'*40);expectedServerComputer='KVP-P0-SERVER';
 serverGuidHistorical='fde67366-90b7-412e-a5ed-c056b5071df2';serverGuidAttested=$false;ipsecIntegration='NOT_INTEGRATED_NOT_QUALIFIED';
 nativeTestsPerformed=$false;commercialSignatureNeutral=$false;productSourceClean=$true;admissionCapability='KVP4_NOT_TESTED_BY_PACKAGING';
 file='Kermaria-VPN-Server-1.0.55-x64-LAB-SSL.msi';sha256=('B'*64);bundleSha256=('C'*64);manifestDetachedCms=$true;
 labReleaseRelativePath="Releases/Serveur/1.0.55/LAB_ONLY/$id";labReleaseIntent='COPY_ONLY_AFTER_VERIFICATION';payloadMappingSha256=('E'*64);msiInspectionSha256=('F'*64)}
foreach($name in @('payload-before-commercial-audit.json','payload-before-lab-audit.json','payload-signed-lab-audit.json','payload-signed-commercial-audit.json','maintenance-signed-lab-audit.json')){
 $proof[$name]=@{sha256=('D'*64);verdict=if($name -like '*-commercial-audit.json'){'FAIL'}else{'PASS'}}
}
Assert-LabServerProvenance $proof $sha $id ('A'*40)
$roundTrip=(ConvertTo-Json -InputObject $proof -Depth 8 -Compress)|ConvertFrom-Json -AsHashtable
Assert-LabServerProvenanceExact $proof $roundTrip
$roundTrip.payloadMappingSha256='0'*64
MustRefuse {Assert-LabServerProvenanceExact $proof $roundTrip}
foreach($field in @('deliveryScope','sourceCommit','sourceBranch','labBuildId','signerThumbprint','expectedServerComputer','ipsecIntegration','labReleaseRelativePath','labReleaseIntent','payloadMappingSha256','msiInspectionSha256')){
 $bad=$proof.Clone();$bad[$field]='incorrect';MustRefuse {Assert-LabServerProvenance $bad $sha $id ('A'*40)}
}
foreach($field in @('publicationPerformed','officialPublicationPerformed','serverGuidAttested','nativeTestsPerformed','commercialSignatureNeutral')){
 $bad=$proof.Clone();$bad[$field]=$true;MustRefuse {Assert-LabServerProvenance $bad $sha $id ('A'*40)}
}
$bad=$proof.Clone();$bad.productSourceClean=$false;MustRefuse {Assert-LabServerProvenance $bad $sha $id ('A'*40)}
$bad=$proof.Clone();$bad.labOnly='true';MustRefuse {Assert-LabServerProvenance $bad $sha $id ('A'*40)}
$bad=$proof.Clone();$bad['payload-signed-lab-audit.json']=@{sha256=('D'*64);verdict='FAIL'};MustRefuse {Assert-LabServerProvenance $bad $sha $id ('A'*40)}
$bad=$proof.Clone();[void]$bad.Remove('payload-before-lab-audit.json');MustRefuse {Assert-LabServerProvenance $bad $sha $id ('A'*40)}
$tokens=$null;$parseErrors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'server/production-edition/msi/Build-Msi.ps1'),[ref]$tokens,[ref]$parseErrors)
if($parseErrors.Count){throw 'Builder syntax invalid.'}
$overwrite=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $node.Left.VariablePath.UserPath -ieq 'SourceCommit'},$true))
if($overwrite.Count){throw 'Pinned SourceCommit must never be reassigned, including case variants.'}
'PASS official main gate, SSL LAB isolation, version, SHA, publication and path refusals (fixtures)'
