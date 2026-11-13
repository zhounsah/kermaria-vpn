param([Parameter(Mandatory=$true)][string]$CredentialFile)
$ErrorActionPreference = 'Stop'
$cred = Import-Clixml -LiteralPath $CredentialFile
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred -ErrorAction Stop -ScriptBlock {
    param($guestCredential)
    $vm = Get-VM -Id 'e44d8b9f-0649-47e4-be63-065f9a761631' -ErrorAction Stop
    if ($vm.Name -ne 'KVP-WDK-BUILD-LAB' -or $vm.State -ne 'Running') { throw 'Identité ou état de la VM WDK inattendu.' }
    Invoke-Command -VMId $vm.Id -Credential $guestCredential -ErrorAction Stop -ScriptBlock {
        $dir = 'C:\LAB_ONLY\reprise-package-20261104'
        $names = @('KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys','kermariavpnlabdatatrial.cat')
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;Files=@(foreach($name in $names){$f=Get-Item -LiteralPath (Join-Path $dir $name) -ErrorAction Stop; [pscustomobject]@{Name=$f.Name;Length=$f.Length;SHA256=(Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash;Authenticode=[string](Get-AuthenticodeSignature -LiteralPath $f.FullName).Status}})}
    }
}
$result | Select-Object Utc,Guest,Files | ConvertTo-Json -Depth 5
