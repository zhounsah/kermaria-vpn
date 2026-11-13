[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidateSet('Install','Uninstall','Start','Stop','Status')][string]$Action,
    [Parameter(Mandatory)][Alias('ExpectedVmUuid')][string]$ExpectedGuestSmbiosUuid,
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [string]$PublishDirectory,
    [switch]$PilotProfiles
)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -iin @('RDC-07','SRV-01','KERMARIA-SRV-01')) { throw 'Hôte interdit : VM de laboratoire autorisée obligatoire.' }
$parsedUuid = [guid]::Empty
if (-not [guid]::TryParse($ExpectedGuestSmbiosUuid, [ref]$parsedUuid) -or $parsedUuid -eq [guid]::Empty) { throw "UUID SMBIOS du systeme invite invalide, distinct de l'UUID Hyper-V." }
$computer = Get-CimInstance Win32_ComputerSystem
# Validate the guest SMBIOS UUID, which differs from Get-VM.Id on Hyper-V.
$uuid = (Get-CimInstance Win32_ComputerSystemProduct).UUID
if (-not $computer.HypervisorPresent -or $uuid -ne $parsedUuid.ToString()) { throw 'VM et UUID attendus non vérifiés.' }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrateur local requis.' }
$name = 'KermariaVpnLabAgent'
function Assert-UnrestrictedServiceSid {
    param([string]$ServiceName)
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    $sidType = Get-ItemPropertyValue -LiteralPath $key -Name ServiceSidType -ErrorAction Stop
    if ($sidType -ne 1) { throw 'SID du service non configuré en unrestricted : démarrage interdit.' }
}
$dir = Join-Path $env:ProgramFiles 'KermariaVpnLabAgent'
$exe = Join-Path $dir 'Kermaria.Agent.exe'
$existing = Get-CimInstance Win32_Service -Filter "Name='$name'"
if ($existing -and ($existing.PathName -notin @(('"' + $exe + '" --service-lab'), ('"' + $exe + '" --service-lab-pilot')) -or $existing.StartName -ne 'LocalSystem')) { throw 'Service existant inattendu : aucune action.' }
switch ($Action) {
    'Status' { Get-Service -Name $name -ErrorAction Stop; return }
    'Install' {
        if ($existing) { throw 'Service déjà présent.' }
        if (-not $PublishDirectory -or -not (Test-Path -LiteralPath (Join-Path $PublishDirectory 'Kermaria.Agent.exe'))) { throw 'Publier le projet et fournir PublishDirectory.' }
        if (Test-Path -LiteralPath $dir) { throw 'Répertoire cible déjà présent : contrôler et retirer manuellement avant installation.' }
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
            $serviceArgument = if ($PilotProfiles) { '--service-lab-pilot' } else { '--service-lab' }
            New-Service -Name $name -BinaryPathName ('"' + $exe + '" ' + $serviceArgument) -DisplayName 'Kermaria VPN Agent LAB_ONLY' -StartupType Manual | Out-Null
            & sc.exe sidtype $name unrestricted | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Service créé, activation du SID échouée ; désinstaller pour revenir en arrière.' }
            Assert-UnrestrictedServiceSid $name
            # A fresh manual LAB_ONLY service keeps the SCM default of no
            # recovery actions. Never restart automatically while a previous
            # driver's session teardown might still be unconfirmed.
        }
    }
    'Start' { if (-not $existing) { throw 'Service absent.' }; Assert-UnrestrictedServiceSid $name; if ($PSCmdlet.ShouldProcess($name,'Démarrer')) { Start-Service $name } }
    'Stop' { if (-not $existing) { throw 'Service absent.' }; if ($PSCmdlet.ShouldProcess($name,'Arrêter')) { Stop-Service $name } }
    'Uninstall' {
        if (-not $existing) { throw 'Service absent.' }
        if ($PSCmdlet.ShouldProcess($name,'Arrêter et désinstaller le service LAB_ONLY')) {
            if ((Get-Service $name).Status -ne 'Stopped') { Stop-Service $name }
            & sc.exe delete $name | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Suppression SCM échouée.' }
        }
    }
}

