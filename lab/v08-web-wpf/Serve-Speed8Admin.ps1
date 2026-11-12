param([Parameter(Mandatory)][string]$Workspace)
$ErrorActionPreference='Stop'
$project='C:\Users\zhounsah\Documents\Dev\Kermaria VPN'
if($env:COMPUTERNAME -ne 'RDC-07'){throw 'OPERATOR_HOST_REQUIRED'}
$private=Join-Path $Workspace '.codex/private-web-qa'
New-Item -ItemType Directory -Force $private | Out-Null
& icacls.exe $private /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' (('*'+[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)+':(OI)(CI)F') | Out-Null
if($LASTEXITCODE -ne 0){throw 'PRIVATE_ACL_FAILED'}
$credential=Import-Clixml -LiteralPath (Join-Path $project '.codex/reprise-appdata-20261111/credentials/KVPMctrlLab.cred.xml')
$hostSession=New-PSSession -ComputerName KERMARIA-SRV-01.home.bzh
try {
 Invoke-Command -Session $hostSession -ArgumentList $credential -ScriptBlock {
  param($cred)
  $id=[guid]'0634154f-b832-42cd-8d81-d556349e5a4f'
  $vm=Get-VM -Id $id
  $nics=@(Get-VMNetworkAdapter -VM $vm)
  if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01' -or $vm.Name -ne 'KVP-MANAGED-CTRL-LAB' -or $vm.State -ne 'Running' -or $nics.Count -ne 1 -or $nics[0].SwitchName -ne 'KVP-SPEED8' -or (Get-VMSwitch KVP-SPEED8).SwitchType -ne 'Private'){throw 'PRIVATE_VM_REQUIRED'}
  $script:v08Guest=New-PSSession -VMId $id -Credential $cred
  Invoke-Command -Session $script:v08Guest -ScriptBlock {if($env:COMPUTERNAME -ne 'KVP-MCTRL-LAB'){throw 'GUEST_MISMATCH'}; Add-Type -AssemblyName System.Net.Http}
 } | Out-Null
 $credential=$null
 $secret=Invoke-Command -Session $hostSession -ScriptBlock { Invoke-Command -Session $script:v08Guest -ScriptBlock { (Get-Content 'C:\ProgramData\KermariaVPN\DEV\ControlApi\service.json' -Raw|ConvertFrom-Json).adminToken } }
 [IO.File]::WriteAllText((Join-Path $private 'admin-token'),[string]$secret)
 $secret=$null
 $listener=[Net.HttpListener]::new();$listener.Prefixes.Add('http://127.0.0.1:5088/');$listener.Start()
 Write-Output 'SPEED8_ADMIN_PROXY_READY http://127.0.0.1:5088/ (real Control API, private PowerShell Direct transport)'
 try {
  while($listener.IsListening){
   $context=$listener.GetContext();$response=$context.Response
   try {
    $path=$context.Request.Url.PathAndQuery
    if($path.StartsWith('/api/') -or $path -eq '/deployment.json'){
     if($context.Request.ContentLength64 -gt 1048576){throw 'REQUEST_TOO_LARGE'}
     $reader=[IO.StreamReader]::new($context.Request.InputStream);$body=$reader.ReadToEnd();$reader.Dispose()
     $headers=@{};foreach($key in @('Authorization','Cookie','Origin','X-KVPN-CSRF','X-KVPN-Login','Idempotency-Key','X-Action-Reason')){if($context.Request.Headers[$key]){$headers[$key]=$context.Request.Headers[$key]}}
     $method=$context.Request.HttpMethod;$contentType=$context.Request.ContentType
     $remote=Invoke-Command -Session $hostSession -ArgumentList $path,$method,$headers,$body,$contentType -ScriptBlock {
      param($p,$m,$h,$b,$ct)
      Invoke-Command -Session $script:v08Guest -ArgumentList $p,$m,$h,$b,$ct -ScriptBlock {
       param($p,$m,$h,$b,$ct)
       $handler=[Net.Http.HttpClientHandler]::new();$handler.UseCookies=$false;$handler.AllowAutoRedirect=$false
       $client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(30)
       $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($m),('http://127.0.0.1:5088'+$p))
       try {
        foreach($key in $h.Keys){$null=$request.Headers.TryAddWithoutValidation($key,[string]$h[$key])}
        if($m -in @('POST','PUT','DELETE','PATCH')){$request.Content=[Net.Http.StringContent]::new([string]$b,[Text.Encoding]::UTF8, $(if($ct){$ct.Split(';')[0]}else{'application/json'}))}
        $reply=$client.SendAsync($request).GetAwaiter().GetResult();$bytes=$reply.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        $outHeaders=@{};foreach($key in @('Set-Cookie','Content-Type','Cache-Control')){if($key -ne 'Content-Type' -and $reply.Headers.Contains($key)){$outHeaders[$key]=@($reply.Headers.GetValues($key))}elseif($key -eq 'Content-Type' -and $reply.Content.Headers.Contains($key)){$outHeaders[$key]=@($reply.Content.Headers.GetValues($key))}}
        [pscustomobject]@{status=[int]$reply.StatusCode;headers=$outHeaders;content=[Convert]::ToBase64String($bytes)}
       }finally{$request.Dispose();$client.Dispose()}
      }
     }
     $response.StatusCode=$remote.status
     foreach($key in $remote.headers.Keys){foreach($value in $remote.headers[$key]){$response.Headers.Add($key,[string]$value)}}
     $bytes=[Convert]::FromBase64String($remote.content)
    }else{
     $webRoot=Join-Path $Workspace 'server/web/dist';$relative=[Uri]::UnescapeDataString($context.Request.Url.AbsolutePath).TrimStart('/')
     $file=[IO.Path]::GetFullPath((Join-Path $webRoot $relative))
     if(!$file.StartsWith($webRoot+'\',[StringComparison]::OrdinalIgnoreCase) -and $file -ne $webRoot){throw 'STATIC_PATH_INVALID'}
     if(!(Test-Path -LiteralPath $file -PathType Leaf)){$file=Join-Path $webRoot 'index.html'}
     $response.ContentType=switch([IO.Path]::GetExtension($file)){'.js'{'text/javascript'}'.css'{'text/css'}'.svg'{'image/svg+xml'}'.png'{'image/png'}default{'text/html; charset=utf-8'}}
     $bytes=[IO.File]::ReadAllBytes($file)
    }
    $response.ContentLength64=$bytes.Length;$response.OutputStream.Write($bytes,0,$bytes.Length)
   }catch{$response.StatusCode=502;Write-Output ('PROXY_ERROR '+$_.Exception.GetType().Name+' '+$_.Exception.Message)}finally{$response.Close()}
  }
 }finally{$listener.Stop();$listener.Close()}
}finally{Invoke-Command -Session $hostSession -ScriptBlock {if($script:v08Guest){Remove-PSSession $script:v08Guest}} -ErrorAction SilentlyContinue;Remove-PSSession $hostSession}
