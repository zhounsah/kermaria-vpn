[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$AssemblyPath,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedAssemblySha256
)
$ErrorActionPreference='Stop'
$path=(Resolve-Path -LiteralPath $AssemblyPath).Path;$signature=Get-AuthenticodeSignature -LiteralPath $path
if((Get-FileHash -LiteralPath $path).Hash -ine $ExpectedAssemblySha256 -or $signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'ASSEMBLY_NOT_VERIFIED'}
$assembly=[Reflection.Assembly]::LoadFrom($path);$sessions=$assembly.GetType('CommercialSessionsApi',$true)
$policyType=$sessions.GetNestedType('EngineLocalPolicy',[Reflection.BindingFlags]'Public,NonPublic');$grantType=$sessions.GetNestedType('LocalPolicyGrant',[Reflection.BindingFlags]'Public,NonPublic')
$constructors=@($policyType.GetConstructors([Reflection.BindingFlags]'Instance,Public,NonPublic')|Where-Object {$_.GetParameters().Count -eq 8})
if($constructors.Count -ne 1){throw 'POLICY_CONTRACT_CHANGED'}
$make={param($revision,$hash,$organization) $v=[object[]]::new(8);$v[0]=1;$v[1]='COMMERCIAL';$v[2]='engine';$v[3]=$organization;$v[4]=$null;$v[5]=$revision;$v[6]=$hash;$v[7]=[Array]::CreateInstance($grantType,0);$constructors[0].Invoke($v)}
$method=$assembly.GetType('CommercialPolicyAuthoringApi',$true).GetMethod('MatchesObservedIpsecPolicy',[Reflection.BindingFlags]'Static,NonPublic,Public')
if($null -eq $method){throw 'COMPARATOR_MISSING'}
$expected='563c1807f96233732eeabf21297377cd02a3bf788941188872bd098ccde11554';$old='f1f6bd8ecb844dc6589743ca499ebadf0f422e69a1e5ccf501058e16d30933e8'
$stale=& $make '1' $old 'ipsec-lab';$same=& $make '3' $expected 'ipsec-lab';$foreign=& $make '3' $expected 'other-org'
$results=@($method.Invoke($null,[object[]]@('ipsec-lab',[uint64]3,$expected,$stale)),$method.Invoke($null,[object[]]@('ipsec-lab',[uint64]3,$expected,$same)),$method.Invoke($null,[object[]]@('ipsec-lab',[uint64]3,$expected,$foreign)))
if($results.Count -ne 3 -or $results[0] -ne $false -or $results[1] -ne $true -or $results[2] -ne $false){throw 'POLICY_COMPARISON_UNEXPECTED'}
[pscustomobject]@{result='PASS';assemblySha256=$ExpectedAssemblySha256;staleRejected=(-not $results[0]);exactAccepted=$results[1];foreignRejected=(-not $results[2]);scope='isolated reflection; no native activation'}
