$ErrorActionPreference='Stop'
$runtime=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\client-protocols-20261110\lab-runtime'
$credential=[pscredential]::new('.\Administrateur',(ConvertTo-SecureString ([IO.File]::ReadAllText((Join-Path $runtime 'windows-admin.secret')).Trim()) -AsPlainText -Force))
$session=New-PSSession -ComputerName KERMARIA-SRV-01.home.bzh
try{
    $items=Invoke-Command -Session $session -ArgumentList $credential -ScriptBlock {
        param($cred)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'Hote different'}
        $v=Get-VM -Id d65dce9c-1f70-4285-b57d-f2cbeb847b72
        if($v.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $v.State -ne 'Running'){throw 'VM differente'}
        Invoke-Command -VMId $v.Id -Credential $cred -ScriptBlock {
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -cne 'KVP-SPEED8-CLI' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'ad8b4d49-9fc3-420a-885f-636d2980675c'){throw 'Identite cliente differente'}
            if(@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '198.18.90.2' -ErrorAction SilentlyContinue).Count -ne 1){throw 'Adresse cliente differente'}
            foreach($name in @('server-results.json','protocol-traces.log')){
                $http=[Net.WebClient]::new();$http.Proxy=$null
                try{$bytes=$http.DownloadData("http://198.18.90.1:8082/$name")}finally{$http.Dispose()}
                if($bytes.Length -gt 16MB){throw 'Preuve trop grande'}
                $sha=[Security.Cryptography.SHA256]::Create()
                try{$hash=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
                [pscustomobject]@{name=$name;sha256=$hash;base64=[Convert]::ToBase64String($bytes)}
            }
        }
    }
    $out=Join-Path $PSScriptRoot '..\evidence\srv01-speed8-20261110'
    foreach($item in $items){
        if($item.name -cnotin @('server-results.json','protocol-traces.log')){throw 'Nom de preuve refuse'}
        $p=Join-Path $out $item.name
        [IO.File]::WriteAllBytes($p,[Convert]::FromBase64String($item.base64))
        if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -cne $item.sha256){throw 'Empreinte de transfert differente'}
        [pscustomobject]@{name=$item.name;length=(Get-Item -LiteralPath $p).Length;sha256=$item.sha256}
    }
}finally{Remove-PSSession $session}
