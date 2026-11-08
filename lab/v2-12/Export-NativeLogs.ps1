param(
    [Parameter(Mandatory)][ValidateSet('C2','Server')][string]$Target,
    [Parameter(Mandatory)][string]$CredentialFile,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference='Stop'
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Nouveau dossier de preuve requis.' }
New-Item -ItemType Directory -Path $OutputDirectory|Out-Null
$credential=Import-Clixml -LiteralPath $CredentialFile
$vmId=if($Target -eq 'C2'){'69cc8775-23ae-4651-90e7-1804cf8ad68b'}else{'c31f4734-7a60-4851-8925-a4c70175a0e1'}
$session=New-PSSession -ComputerName KERMARIA-SRV-01.home.bzh
try {
    Invoke-Command -Session $session -ArgumentList $credential,$vmId -ScriptBlock {param($cred,$id) $script:evidenceGuest=New-PSSession -VMId $id -Credential $cred}
    $files=Invoke-Command -Session $session -ArgumentList $Target -ScriptBlock {
        param($targetName)
        Invoke-Command -Session $script:evidenceGuest -ArgumentList $targetName -ScriptBlock {
            param($targetName)
            $files=if($targetName -eq 'C2') {
                @(Get-ChildItem 'C:\ProgramData\KermariaVPN\ActiveUpdate\ApplyLab' -File -Filter 'msi-*.log')+
                @(Get-ChildItem 'C:\LAB_ONLY\KVP-V212-ACTIVE-20261108\client-msi-recipe-026' -File|Where-Object Extension -in @('.log','.json'))+
                @(Get-ChildItem 'C:\LAB_ONLY\KVP-V212-ACTIVE-20261108\rollback-to-clean-A024' -File -Filter '*.log')+
                @(Get-ChildItem 'C:\ProgramData\KermariaVPN\ActiveUpdate\History\0d687aae-d4d6-4820-85fe-7100cfda822a' -File|Where-Object Name -in @('operator-repair.log','operator-repair.v1.json','helper-last-failure.v1.json'))
            } else {
                @(Get-ChildItem 'C:\LAB_ONLY\KermariaVPN\V212ServerRecipe-ps51-fixed' -File|Where-Object Extension -in @('.json','.jsonl'))+
                @(Get-ChildItem 'C:\LAB_ONLY\KermariaVPN\V212Reprise-3dc785425e9948dfa0d5ab188662d434\publication' -File|Where-Object Extension -eq '.json')
            }
            foreach($file in $files) {
                if($file.Length -gt 64MB -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Journal trop grand ou redirigé.'}
                [pscustomobject]@{path=$file.FullName;name=$file.Name;size=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName).Hash}
            }
        }
    }
    foreach($file in $files) {
        $destination=Join-Path $OutputDirectory $file.name
        $stream=[IO.FileStream]::new($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            for($offset=0L;$offset -lt $file.size;) {
                $count=[int][Math]::Min(2MB,$file.size-$offset)
                $chunk=Invoke-Command -Session $session -ArgumentList $file.path,$offset,$count -ScriptBlock {
                    param($path,$position,$count)
                    Invoke-Command -Session $script:evidenceGuest -ArgumentList $path,$position,$count -ScriptBlock {
                        param($path,$position,$count)
                        $logStream=[IO.FileStream]::new($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                        try {
                            $logStream.Position=$position;$bytes=New-Object byte[] $count;$read=0
                            while($read -lt $count){$n=$logStream.Read($bytes,$read,$count-$read);if($n -eq 0){throw 'Journal tronqué.'};$read+=$n}
                            [Convert]::ToBase64String($bytes)
                        } finally {$logStream.Dispose()}
                    }
                }
                $bytes=[Convert]::FromBase64String($chunk);$stream.Write($bytes,0,$bytes.Length);$offset+=$bytes.Length
            }
            $stream.Flush($true)
        } finally {$stream.Dispose()}
        if((Get-FileHash -LiteralPath $destination).Hash -ne $file.sha256){throw 'Journal modifié pendant la collecte.'}
    }
    $files|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $OutputDirectory 'manifest.json') -Encoding utf8
    $files|Select-Object name,size,sha256|ConvertTo-Json -Depth 4
} finally {
    Invoke-Command -Session $session -ScriptBlock {if($script:evidenceGuest){Remove-PSSession $script:evidenceGuest}} -ErrorAction SilentlyContinue
    Remove-PSSession $session
}
