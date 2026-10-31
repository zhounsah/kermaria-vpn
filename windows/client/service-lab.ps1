[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidateSet('Install','Uninstall','Start','Stop','Status')][string]$Action,
    [Parameter(Mandatory)][string]$ExpectedVmUuid,
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [string]$PublishDirectory
)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ieq 'RDC-07') { throw 'RDC-07 interdit : VM de laboratoire autorisÃ©e obligatoire.' }
$computer = Get-CimInstance Win32_ComputerSystem
$uuid = (Get-CimInstance Win32_ComputerSystemProduct).UUID
if (-not $computer.HypervisorPresent -or $uuid -ne $ExpectedVmUuid -or $uuid -match '^(0|-)+$') { throw 'VM et UUID attendus non vÃ©rifiÃ©s.' }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrateur local requis.' }
$name = 'KermariaVpnLabAgent'
$dir = Join-Path $env:ProgramFiles 'KermariaVpnLabAgent'
$exe = Join-Path $dir 'Kermaria.Agent.exe'
$existing = Get-CimInstance Win32_Service -Filter "Name='$name'"
if ($existing -and $existing.PathName -ne ('"' + $exe + '" --service-lab')) { throw 'Service existant inattendu : aucune action.' }
switch ($Action) {
    'Status' { Get-Service -Name $name -ErrorAction Stop; return }
    'Install' {
        if ($existing) { throw 'Service dÃ©jÃ  prÃ©sent.' }
        if (-not $PublishDirectory -or -not (Test-Path -LiteralPath (Join-Path $PublishDirectory 'Kermaria.Agent.exe'))) { throw 'Publier le projet et fournir PublishDirectory.' }
        if ($PSCmdlet.ShouldProcess("$env:COMPUTERNAME / $uuid", 'Installer le service LAB_ONLY')) {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetAccessRuleProtection($true,$false)
            foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                $acl.AddAccessRule($rule)
            }
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            Set-Acl -LiteralPath $dir -AclObject $acl
            Copy-Item -Path (Join-Path $PublishDirectory '*') -Destination $dir -Recurse -Force
            New-Service -Name $name -BinaryPathName ('"' + $exe + '" --service-lab') -DisplayName 'Kermaria VPN Agent LAB_ONLY' -StartupType Manual | Out-Null
            & sc.exe failure $name reset= 86400 actions= restart/5000/restart/30000 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Service crÃ©Ã©, configuration de reprise Ã©chouÃ©e ; dÃ©sinstaller pour revenir en arriÃ¨re.' }
        }
    }
    'Start' { if (-not $existing) { throw 'Service absent.' }; if ($PSCmdlet.ShouldProcess($name,'DÃ©marrer')) { Start-Service $name } }
    'Stop' { if (-not $existing) { throw 'Service absent.' }; if ($PSCmdlet.ShouldProcess($name,'ArrÃªter')) { Stop-Service $name } }
    'Uninstall' {
        if (-not $existing) { throw 'Service absent.' }
        if ($PSCmdlet.ShouldProcess($name,'ArrÃªter et dÃ©sinstaller le service LAB_ONLY')) {
            if ((Get-Service $name).Status -ne 'Stopped') { Stop-Service $name }
            & sc.exe delete $name | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Suppression SCM Ã©chouÃ©e.' }
        }
    }
}
