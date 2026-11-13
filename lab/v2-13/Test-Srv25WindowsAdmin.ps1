param([Parameter(Mandatory)][guid]$ExpectedMachineUuid,[switch]$ExpectDenied)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne $ExpectedMachineUuid){throw 'Machine différente'}
$origin='http://127.0.0.1:5090'
$result=[ordered]@{utc=[DateTimeOffset]::UtcNow.ToString('o');identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name;windowsLogin=$null;capabilities=$null;anonymous=$null;missingCsrf=$null;assets=@();error=$null}
try {
    try { Invoke-WebRequest -UseBasicParsing -Uri ($origin+'/api/v1/capabilities')|Out-Null; $result.anonymous=200 }
    catch { if($_.Exception.Response){$result.anonymous=[int]$_.Exception.Response.StatusCode}else{throw} }
    $session=New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $reply=Invoke-WebRequest -UseBasicParsing -Uri ($origin+'/api/v1/admin-session/windows-login') -Method Post -UseDefaultCredentials -WebSession $session -Headers @{Origin=$origin;'X-KVPN-Login'='1'}
    $result.windowsLogin=[int]$reply.StatusCode
    $login=$reply.Content|ConvertFrom-Json
    if($login.mode -ne 'PREPRODUCTION_CANDIDATE' -or -not $login.csrf){throw 'Session absente'}
    $caps=Invoke-WebRequest -UseBasicParsing -Uri ($origin+'/api/v1/capabilities') -WebSession $session
    $result.capabilities=$caps.Content|ConvertFrom-Json
    try { Invoke-WebRequest -UseBasicParsing -Uri ($origin+'/api/v1/admin-session/logout') -Method Post -WebSession $session -Headers @{Origin=$origin}|Out-Null; $result.missingCsrf=200 }
    catch { if($_.Exception.Response){$result.missingCsrf=[int]$_.Exception.Response.StatusCode}else{throw} }
    $page=Invoke-WebRequest -UseBasicParsing -Uri ($origin+'/')
    $result.assets=@(foreach($m in [regex]::Matches($page.Content,'(?:src|href)="(/assets/[^"]+)"')){$response=Invoke-WebRequest -UseBasicParsing -Uri ($origin+$m.Groups[1].Value);[ordered]@{path=$m.Groups[1].Value;http=[int]$response.StatusCode}})
    Invoke-WebRequest -UseBasicParsing -Uri ($origin+'/api/v1/admin-session/logout') -Method Post -WebSession $session -Headers @{Origin=$origin;'X-KVPN-CSRF'=$login.csrf}|Out-Null
} catch {
    if($ExpectDenied -and $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 403){$result.windowsLogin=403}
    else{$result.error=$_.Exception.Message}
}
$path=if($ExpectDenied){'C:\KermariaQualification\V213-SRV25\windows-admin-denied-result.json'}else{'C:\KermariaQualification\V213-SRV25\windows-admin-result.json'}
[IO.File]::WriteAllText($path,($result|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
if($ExpectDenied){if($result.windowsLogin -ne 403 -or $result.anonymous -ne 401 -or $result.error){exit 1}}
elseif($result.windowsLogin -ne 200 -or $result.capabilities.role -ne 'admin' -or $result.anonymous -ne 401 -or $result.missingCsrf -ne 403 -or $result.error){exit 1}
