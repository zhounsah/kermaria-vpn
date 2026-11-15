Set-StrictMode -Version Latest

function Get-LabServerServicePlan {
 param([Parameter(Mandatory)][string]$InstallRoot,[Parameter(Mandatory)][string]$DataRoot)
 foreach($path in @($InstallRoot,$DataRoot)) {
  if(-not [IO.Path]::IsPathFullyQualified($path) -or $path.StartsWith('\\') -or $path.Contains('"')){throw 'Local absolute service paths required.'}
 }
 $install=[IO.Path]::GetFullPath($InstallRoot).TrimEnd('\');$data=[IO.Path]::GetFullPath($DataRoot).TrimEnd('\')
 if($data.StartsWith($install+'\',[StringComparison]::OrdinalIgnoreCase) -or $install.StartsWith($data+'\',[StringComparison]::OrdinalIgnoreCase) -or $install -ieq $data){throw 'Data and binaries must be separate.'}
 @(
  [ordered]@{name='KermariaVpnServerLabEngine';binary=(Join-Path $install 'host/Kermaria.ServerTls.Host.exe');arguments=@('--service','--config',(Join-Path $data 'host.json'));startup='Manual';role='engine'},
  [ordered]@{name='KermariaVpnServerLabManagement';binary=(Join-Path $install 'api/Kermaria.ControlApi.exe');arguments=@('--service-server-lab','--config',(Join-Path $data 'management.json'));startup='Manual';role='management'},
  [ordered]@{name='KermariaVpnServerLabCrl';binary=(Join-Path $install 'crl/CrlService.exe');arguments=@();startup='Manual';role='crl'}
 )
}
function Assert-LabServerMachine {
 $machine=(Get-CimInstance Win32_ComputerSystemProduct).UUID
 if($env:COMPUTERNAME -ine 'KVP-MCTRL-LAB' -or $machine -ine '28a326a2-2bb1-4480-899e-71825c2b9405'){throw 'Only the explicitly authorized KVP controller VM is supported.'}
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
 if(-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Elevated LAB administrator required.'}
}
function Get-LabServiceCommand($Plan,[string]$DataRoot) {
 $arguments=@($Plan.arguments)
 if($Plan.role -eq 'crl'){
  $config=Get-Content -LiteralPath (Join-Path $DataRoot 'crl-public.json') -Raw|ConvertFrom-Json
  if($config.url -notmatch '^http://127\.0\.0\.1:[0-9]{1,5}$' -or ([uri]$config.url).Port -eq 443 -or $config.issuerSha256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'CRL LAB public configuration invalid.'}
  foreach($path in @($config.path,$config.issuerCertificatePath,$config.checkpointPath)){if(-not [IO.Path]::IsPathFullyQualified($path) -or $path.StartsWith('\\') -or $path.Contains('"')){throw 'Local public CRL paths required.'}}
  $arguments=@('--urls',$config.url,'--Crl:ServiceName',$Plan.name,'--Crl:Path',$config.path,'--Crl:IssuerCertificatePath',$config.issuerCertificatePath,'--Crl:IssuerSha256',$config.issuerSha256,'--Crl:CheckpointPath',$config.checkpointPath,'--Crl:RenewEnabled','false')
 }
 foreach($value in @($Plan.binary)+$arguments){if($value.Contains('"')){throw 'Unexpected quote in service argument.'}}
 return '"'+$Plan.binary+'" '+(($arguments|ForEach-Object {'"'+$_+'"'}) -join ' ')
}
function Register-LabServerServices {
 param([Parameter(Mandatory)][string]$InstallRoot,[Parameter(Mandatory)][string]$DataRoot)
 Assert-LabServerMachine
 $plans=Get-LabServerServicePlan $InstallRoot $DataRoot
 foreach($plan in $plans){
  if(-not (Test-Path -LiteralPath $plan.binary -PathType Leaf)){throw 'Signed edition must be staged first.'}
  $command=Get-LabServiceCommand $plan $DataRoot
  $existing=Get-CimInstance Win32_Service -Filter ("Name='"+$plan.name+"'")
  if($existing){if($existing.State -ne 'Stopped' -or $existing.PathName -cne $command){throw 'Existing service differs or is running; refuse replacement.'}}
  else{New-Service -Name $plan.name -BinaryPathName $command -DisplayName ('Kermaria VPN Server LAB '+$plan.role) -StartupType Manual | Out-Null}
  & "$env:windir/System32/sc.exe" failure $plan.name reset= 86400 actions= 'restart/30000/restart/60000' | Out-Null
  if($LASTEXITCODE -ne 0){throw 'LAB recovery configuration failed.'}
 }
 'Registered LAB services stopped; no data/configuration/keys generated and no service started.'
}
