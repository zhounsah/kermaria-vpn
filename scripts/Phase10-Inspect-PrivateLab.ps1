# LAB_ONLY : audit strict et en lecture seule du laboratoire Phase 10.
[CmdletBinding()]
param([switch]$Guests)
$ErrorActionPreference = 'Stop'
$vmData = Invoke-Command -ComputerName 'KERMARIA-SRV-01' -ScriptBlock {
  if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'Wrong Hyper-V host' }
  $netA = Get-VMSwitch -Name 'vSwitch-KVP-P10-NDIS-TEST' -ErrorAction Stop
  $netB = Get-VMSwitch -Name 'vSwitch-KVP-P10-B' -ErrorAction Stop
  if ($netA.SwitchType -ne 'Private' -or $netB.SwitchType -ne 'Private' -or
      $netA.Id -ne [guid]'b1d46dbf-e293-474a-a455-07abfa885d3d' -or
      $netB.Id -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96') { throw 'Isolation switch mismatch' }
  $specs = @(
    @('KVP-P10-NDIS-TEST-01','d581af1b-7270-4374-a5db-fe4f71283374','vSwitch-KVP-P10-NDIS-TEST'),
    @('KVP-P10-CLIENT-B','6ccfd791-95fb-407e-8836-0f16d4f20d7e','vSwitch-KVP-P10-B'),
    @('KVP-P10-SERVER','c31f4734-7a60-4851-8925-a4c70175a0e1','vSwitch-KVP-P10-B,vSwitch-KVP-P10-NDIS-TEST')
  )
  foreach ($spec in $specs) {
    $vm = Get-VM -Id ([guid]$spec[1]) -ErrorAction Stop
    if ($vm.Name -cne $spec[0]) { throw 'Unexpected VM identity' }
    $nics = @(Get-VMNetworkAdapter -VMName $vm.Name -ErrorAction Stop)
    $actual = (@($nics | ForEach-Object { $_.SwitchName } | Sort-Object) -join ',')
    $expected = (@($spec[2].Split(',') | Sort-Object) -join ',')
    if ($actual -cne $expected -or $nics.Count -ne $spec[2].Split(',').Count) { throw ('Unexpected NIC topology: ' + $vm.Name) }
    $fw = Get-VMFirmware -VMName $vm.Name
    $security = Get-VMSecurity -VMName $vm.Name
    [pscustomobject]@{
      Role=$vm.Name; VmId=[string]$vm.Id; State=[string]$vm.State
      MemoryGiB=[math]::Round($vm.MemoryAssigned/1GB,2); Cpu=$vm.ProcessorCount
      Switches=$actual; SecureBoot=[string]$fw.SecureBoot
      Tpm=$security.TpmEnabled; Pulse=(Get-VMIntegrationService -VMName $vm.Name -Name 'Pulsation').PrimaryStatusDescription
      Disks=@(Get-VMHardDiskDrive -VMName $vm.Name | ForEach-Object { $_.Path })
    }
  }
} -ErrorAction Stop
Write-Output ($vmData | ConvertTo-Json -Depth 5)
if (-not $Guests) { return }
$root = Join-Path $env:LOCALAPPDATA 'KermariaVPN'
$guestSpecs = @(
  @('KVP-P10-NDIS-TEST-01','d581af1b-7270-4374-a5db-fe4f71283374','KVPLabTest.cred.xml'),
  @('KVP-P10-CLIENT-B','6ccfd791-95fb-407e-8836-0f16d4f20d7e','KVPP10ClientB.cred.xml'),
  @('KVP-P10-SERVER','c31f4734-7a60-4851-8925-a4c70175a0e1','KVPP10Server.cred.xml')
)
foreach ($entry in $guestSpecs) {
  $path = Join-Path $root $entry[2]
  if (-not (Test-Path -LiteralPath $path)) { throw ('Missing local encrypted credential: ' + $entry[2]) }
  $credential = Import-Clixml -LiteralPath $path
  if ($credential -isnot [System.Management.Automation.PSCredential]) { throw 'Invalid credential file' }
  $vmId = [guid]$entry[1]
  $report = Invoke-Command -ComputerName 'KERMARIA-SRV-01' -ArgumentList $vmId,$credential -ScriptBlock {
    param($id,$cred)
    $vm = Get-VM -Id $id -ErrorAction Stop
    if ($vm.State -ne 'Running') { throw 'Guest is not running' }
    Invoke-Command -VMId $vm.Id -Credential $cred -ErrorAction Stop -ScriptBlock {
      $os = Get-CimInstance Win32_OperatingSystem
      $computer = Get-CimInstance Win32_ComputerSystem
      $secureBoot = try { Confirm-SecureBootUEFI -ErrorAction Stop } catch { $null }
      $tpm = try { (Get-Tpm -ErrorAction Stop).TpmPresent } catch { $null }
      $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
      $principal = [Security.Principal.WindowsPrincipal]::new($identity)
      $membership = try { @((Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]'S-1-5-32-544') -ErrorAction Stop) | Where-Object {$_.SID.Value -eq $identity.User.Value}).Count -gt 0 } catch { $null }
      [pscustomobject]@{
        GuestComputer=$env:COMPUTERNAME; OS=$os.Caption; Build=$os.BuildNumber
        DomainMember=$computer.PartOfDomain; SecureBoot=$secureBoot; TpmPresent=$tpm
        ElevatedAdminToken=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        AdminGroupMember=$membership
        HasAdminGroupSid=(@($identity.Groups | Where-Object { $_.Value -eq 'S-1-5-32-544' }).Count -gt 0)
        Adapters=@(Get-NetAdapter | Select-Object Name,InterfaceDescription,MacAddress,Status,ifIndex)
        IPv4=@(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,IPAddress,PrefixLength,PrefixOrigin)
        Routes=@(Get-NetRoute -AddressFamily IPv4 | Select-Object InterfaceAlias,DestinationPrefix,NextHop)
        Forwarding=@(Get-NetIPInterface -AddressFamily IPv4 | Select-Object InterfaceAlias,Forwarding,Dhcp)
      }
    }
  } -ErrorAction Stop
  Write-Output ($report | ConvertTo-Json -Depth 5)
}
