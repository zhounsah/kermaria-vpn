[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ObservationPath,
    [Parameter(Mandatory)][string]$AssemblyPath,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedAssemblySha256
)
$ErrorActionPreference='Stop'
$observation=Get-Content -Raw -LiteralPath $ObservationPath|ConvertFrom-Json
if($observation.draftHash -notmatch '^[a-f0-9]{64}$' -or -not $observation.configurationJson){throw 'OBSERVATION_INVALID'}
$path=(Resolve-Path -LiteralPath $AssemblyPath).Path
$sig=Get-AuthenticodeSignature -LiteralPath $path
if((Get-FileHash -LiteralPath $path).Hash -ine $ExpectedAssemblySha256 -or $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'ASSEMBLY_NOT_VERIFIED'}
$assembly=[Reflection.Assembly]::LoadFrom($path);$runtime=$assembly.GetType('WindowsLocalIpsecRuntime',$true)
$intentType=$runtime.GetNestedType('Intent',[Reflection.BindingFlags]'Public,NonPublic')
$constructors=@($intentType.GetConstructors([Reflection.BindingFlags]'Instance,Public,NonPublic')|Where-Object {$_.GetParameters().Count -eq 6})
if($constructors.Count -ne 1){throw 'INTENT_CONTRACT_CHANGED'}
$intent=$constructors[0].Invoke([object[]]@('ipsec-lab-port-tunnel',$observation.draftHash,$observation.configurationJson,$null,$true,'ipsec-lab'))
$parse=$runtime.GetMethod('Parse',[Reflection.BindingFlags]'Static,NonPublic,Public')
$profile=$parse.Invoke($null,[object[]]@($intent,$false,$true))
if($profile.Name -cne 'kvp-ipsec-lab-port-tunnel' -or $profile.IkeVersion -cne 'ikev1' -or $profile.LocalIkePort -ne 55424 -or $profile.LocalNatTPort -ne 55425 -or $profile.LocalSelector -cne '10.245.31.0/24' -or $profile.RemoteSelector -cne '10.245.32.0/24'){throw 'PARSED_PROFILE_MISMATCH'}
[pscustomobject]@{result='PASS';assemblySha256=$ExpectedAssemblySha256;draftSha256=$observation.draftHash;ike=$profile.IkeVersion;localPort=$profile.LocalIkePort;nattPort=$profile.LocalNatTPort;localSelector=$profile.LocalSelector;remoteSelector=$profile.RemoteSelector;scope='offline parser, not a tunnel'}
