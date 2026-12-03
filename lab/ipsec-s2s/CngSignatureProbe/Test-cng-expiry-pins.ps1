[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$FixtureDirectory)
$ErrorActionPreference='Stop'

# Fixture locale uniquement : ne lance ni build, ni sonde, ni contrôle de
# certificat ; ne lit que les trois sources C et la fonction de pins.
$repo=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$out=[IO.Path]::GetFullPath($FixtureDirectory)
if($out.Equals($repo,[StringComparison]::OrdinalIgnoreCase) -or $out.StartsWith($repo.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'FIXTURE_MUST_BE_OUTSIDE_REPOSITORY'}
if(Test-Path -LiteralPath $out){throw 'FIXTURE_DIRECTORY_EXISTS'}
$parent=Split-Path -Parent $out
if(-not (Test-Path -LiteralPath $parent -PathType Container)){throw 'FIXTURE_PARENT_MISSING'}
for($p=Get-Item -LiteralPath $parent;$null -ne $p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'FIXTURE_REPARSE_ANCESTOR'}}

$build=Join-Path $PSScriptRoot 'Build-cng-expiry-lab.ps1'
$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile($build,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'BUILD_SCRIPT_PARSE_FAILED'}
$found=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-ExpirySourcePin'},$true))
if($found.Count -ne 1){throw 'PIN_FUNCTION_MISSING_OR_AMBIGUOUS'}
Invoke-Expression $found[0].Extent.Text

New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
function Write-NewBytes([string]$Name,[byte[]]$Bytes) {
    $file=[IO.File]::Open((Join-Path $out $Name),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$file.Write($Bytes,0,$Bytes.Length)} finally {$file.Dispose()}
}
function To-Lf([byte[]]$Bytes) {
    $result=[IO.MemoryStream]::new()
    try {
        for($i=0;$i -lt $Bytes.Length;$i++){
            if($Bytes[$i] -eq 13){
                if($i+1 -ge $Bytes.Length -or $Bytes[$i+1] -ne 10){throw 'UNEXPECTED_SOURCE_CR'}
                $i++;$result.WriteByte(10)
            } else {$result.WriteByte($Bytes[$i])}
        }
        return ,$result.ToArray()
    } finally {$result.Dispose()}
}
function With-Crlf([byte[]]$Bytes,[bool]$FirstOnly) {
    $result=[IO.MemoryStream]::new();$changed=0
    try {
        foreach($byte in $Bytes){
            if($byte -eq 10 -and (-not $FirstOnly -or $changed -eq 0)){$result.WriteByte(13);$changed++}
            $result.WriteByte($byte)
        }
        if($changed -eq 0){throw 'SOURCE_WITHOUT_NEWLINE'}
        return ,$result.ToArray()
    } finally {$result.Dispose()}
}
$sources=@(
    @{kind='probe';path=(Join-Path $PSScriptRoot 'cng-expiry-lab-probe.c')},
    @{kind='bridge';path=(Join-Path $repo 'ops\ipsec-windows\cng_strongswan_key.c')},
    @{kind='adapter';path=(Join-Path $repo 'ops\ipsec-windows\cng_ecdsa_sign.c')}
)
foreach($source in $sources){
    $original=[IO.File]::ReadAllBytes($source.path)
    if($original.Length -lt 2){throw 'SOURCE_TOO_SHORT'}
    Write-NewBytes ($source.kind+'-original.c') $original
    [byte[]]$lf=To-Lf $original
    [byte[]]$crlf=With-Crlf $lf $false
    [byte[]]$mixed=With-Crlf $lf $true
    [byte[]]$changed=$lf.Clone();$changed[0]=$changed[0] -bxor 1
    foreach($variant in @(@{name='lf';bytes=$lf},@{name='crlf';bytes=$crlf},@{name='mixed';bytes=$mixed},@{name='changed';bytes=$changed})){
        Write-NewBytes ($source.kind+'-'+$variant.name+'.c') $variant.bytes
    }
    foreach($form in @('lf','crlf')){if(-not (Test-ExpirySourcePin (Join-Path $out ($source.kind+'-'+$form+'.c')) $source.kind)){throw ('EXPECTED_FORM_REJECTED_'+$source.kind+'_'+$form)}}
    foreach($form in @('mixed','changed')){if(Test-ExpirySourcePin (Join-Path $out ($source.kind+'-'+$form+'.c')) $source.kind){throw ('ALTERED_FORM_ACCEPTED_'+$source.kind+'_'+$form)}}
    if(Test-ExpirySourcePin (Join-Path $out ($source.kind+'-lf.c')) 'unknown'){throw 'UNKNOWN_KIND_ACCEPTED'}
}
if(Test-ExpirySourcePin (Join-Path $out 'probe-lf.c') 'bridge'){throw 'CROSS_KIND_ACCEPTED'}
if(Test-ExpirySourcePin (Join-Path $out 'missing.c') 'probe'){throw 'MISSING_FILE_ACCEPTED'}
[pscustomobject]@{verdict='PASS';scope='source-pin-fixtures-only';fixtureDirectory=$out;sourceCount=3;validForms=6;rejectedAlteredForms=6;limits='No build, probe, certificate, key or VM'} | ConvertTo-Json -Compress
