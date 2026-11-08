param(
    [Parameter(Mandatory)][ValidateSet('Server','Client','Peer')][string]$Role,
    [Parameter(Mandatory)][string]$SourceFile,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_.-]{1,80}$')][string]$StageName,
    [string]$RunDirectory='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-13'
)
$ErrorActionPreference='Stop'
$file=Get-Item -LiteralPath $SourceFile
if($file.PSIsContainer -or $file.Name -match '(?i)\.pfx$|\.cred\.xml$|password\.txt$|(-key|private)\.(der|pem)$'){throw 'Seuls les artefacts et données publics sont transférables par cet outil.'}
$hash=(Get-FileHash -LiteralPath $file.FullName).Hash
$vm=Get-Content -LiteralPath (Join-Path $RunDirectory ('evidence\vm-created-'+$Role+'.json')) -Raw|ConvertFrom-Json
$credential=Import-Clixml -LiteralPath (Join-Path $RunDirectory ('private\'+$Role+'.cred.xml'))
$session=New-PSSession -ComputerName KERMARIA-SRV-01.home.bzh
try {
    $destination=Invoke-Command -Session $session -ArgumentList $credential,$vm,$StageName,$file.Name -ScriptBlock {
        param($cred,$record,$stage,$name)
        $target=Get-VM -Id $record.id
        if($target.Name -ne $record.name -or $target.Name -notlike 'KVP-V213-*-CLEAN-20261108'){throw 'VM hors campagne.'}
        $script:candidateGuest=New-PSSession -VMId $target.Id -Credential $cred
        Invoke-Command -Session $script:candidateGuest -ArgumentList $stage,$name,$record.computer -ScriptBlock {
            param($stage,$name,$expectedComputer)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne $expectedComputer){throw 'Identité Windows différente.'}
            $directory='C:\KermariaVPN-Staging\V213\'+$stage
            if(-not(Test-Path -LiteralPath $directory)) {
                New-Item -ItemType Directory -Path $directory -Force|Out-Null
                & icacls.exe $directory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
                if($LASTEXITCODE -ne 0){throw 'Protection du staging non appliquée.'}
            }
            $item=Get-Item -LiteralPath $directory -Force
            if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Staging redirigé.'}
            $acl=Get-Acl -LiteralPath $directory
            if(-not $acl.AreAccessRulesProtected){throw 'Staging non protégé.'}
            foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
                if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'Staging trop accessible.'}
            }
            $path=Join-Path $directory $name
            if(Test-Path -LiteralPath $path){throw 'Artefact déjà présent ; aucune substitution.'}
            $path
        }
    }
    $stream=[IO.File]::OpenRead($file.FullName)
    try {
        $buffer=New-Object byte[] (2MB);$offset=0L
        while(($count=$stream.Read($buffer,0,$buffer.Length)) -gt 0) {
            $chunk=[Convert]::ToBase64String($buffer,0,$count)
            Invoke-Command -Session $session -ArgumentList $destination,$offset,$chunk -ScriptBlock {
                param($path,$offset,$chunk)
                Invoke-Command -Session $script:candidateGuest -ArgumentList $path,$offset,$chunk -ScriptBlock {
                    param($path,$offset,$chunk)
                    $mode=if($offset -eq 0){[IO.FileMode]::CreateNew}else{[IO.FileMode]::Open}
                    $output=[IO.FileStream]::new($path,$mode,[IO.FileAccess]::Write,[IO.FileShare]::None)
                    try{if($output.Length -ne $offset){throw 'Transfert non séquentiel.'};$bytes=[Convert]::FromBase64String($chunk);$output.Position=$offset;$output.Write($bytes,0,$bytes.Length);$output.Flush($true)}finally{$output.Dispose()}
                }
            }
            $offset+=$count
        }
    }finally{$stream.Dispose()}
    $record=Invoke-Command -Session $session -ArgumentList $destination,$hash -ScriptBlock {
        param($path,$hash)
        Invoke-Command -Session $script:candidateGuest -ArgumentList $path,$hash -ScriptBlock {
            param($path,$hash)
            if((Get-FileHash -LiteralPath $path).Hash -ne $hash){throw 'Empreinte transférée non conforme.'}
            [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');computer=$env:COMPUTERNAME;path=$path;bytes=(Get-Item -LiteralPath $path).Length;sha256=$hash}
        }
    }
    $record|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $RunDirectory ('evidence\transfer-'+$Role+'-'+$StageName+'-'+$file.Name+'.json')) -Encoding utf8
    $record|ConvertTo-Json -Depth 4
}finally{
    Invoke-Command -Session $session -ScriptBlock {if($script:candidateGuest){Remove-PSSession $script:candidateGuest}} -ErrorAction SilentlyContinue
    Remove-PSSession $session
}
