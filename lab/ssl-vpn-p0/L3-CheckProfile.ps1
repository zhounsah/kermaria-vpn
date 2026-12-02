[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]{1,64}$')][string]$Organization,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]{1,64}$')][string]$Hub,
    [Parameter(Mandatory)][ValidateRange(1,18446744073709551615)][UInt64]$ExpectedRevision
)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KVP-P0-CLONE1') { throw 'Clone non reconnu.' }
# Hash authenticates only the supplied reference, not the source of the profile.
$item = Get-Item -LiteralPath $Path -ErrorAction Stop
if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 1 -or $item.Length -gt 65536) { throw 'Document de profil invalide.' }
$bytes = [IO.File]::ReadAllBytes($item.FullName)
$sha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
if ($sha -cne $ExpectedSha256.ToUpperInvariant()) { throw 'Empreinte de profil différente.' }
$document = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
if ($document.Mode -cne 'ACTIVE_CANDIDATE' -or @($document.Profiles).Count -ne 1) { throw 'Document de profil ambigu.' }
$p = $document.Profiles[0]
$dhcp = $p.PSObject.Properties['EthernetDhcp']
if ($p.Organization -cne $Organization -or $p.Hub -cne $Hub -or [UInt64]$p.Revision -ne $ExpectedRevision -or
    ($null -ne $dhcp -and ($dhcp.Value -isnot [bool] -or $dhcp.Value)) -or $p.Authentication -cne 'DirectoryPassword' -or $p.Protocol -cne 'kermaria' -or
    $p.Port -lt 1 -or $p.Vlan -lt 1 -or $p.Vlan -gt 4094 -or
    $p.LocalMac -notmatch '^[0-9A-Fa-f]{12}$' -or $p.PeerMac -notmatch '^[0-9A-Fa-f]{12}$' -or $p.LocalMac -ieq $p.PeerMac -or
    $p.LocalMac -eq '000000000000' -or $p.PeerMac -eq '000000000000' -or
    ([Convert]::ToByte($p.LocalMac.Substring(0,2),16) -band 1) -ne 0 -or ([Convert]::ToByte($p.PeerMac.Substring(0,2),16) -band 1) -ne 0) { throw 'Portée ou identité du profil L3 non reconnue.' }
$local = $null; $peer = $null
if (-not [Net.IPAddress]::TryParse([string]$p.LocalIp,[ref]$local) -or -not [Net.IPAddress]::TryParse([string]$p.PeerIp,[ref]$peer) -or
    $local.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $peer.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'Paire IPv4 L3 invalide.' }
$a=$local.GetAddressBytes(); $b=$peer.GetAddressBytes()
if (-not ($a[0] -eq 10 -or ($a[0] -eq 172 -and $a[1] -ge 16 -and $a[1] -le 31) -or ($a[0] -eq 192 -and $a[1] -eq 168)) -or
    $a[0] -ne $b[0] -or $a[1] -ne $b[1] -or $a[2] -ne $b[2] -or ($a[3] -band 252) -ne ($b[3] -band 252) -or
    ($a[3] -band 3) -notin @(1,2) -or ($b[3] -band 3) -notin @(1,2) -or $local.Equals($peer)) { throw 'Paire /30 non reconnue.' }
[ordered]@{schema='kermaria-l3-profile-preflight-v1';utc=[DateTimeOffset]::UtcNow.ToString('o');computer=$env:COMPUTERNAME;
    sha256=$sha;profileId=$p.Id;organization=$Organization;hub=$Hub;revision=[string]$ExpectedRevision;
    authentication=$p.Authentication;localIp=$p.LocalIp;peerIp=$p.PeerIp;localMac=$p.LocalMac;peerMac=$p.PeerMac;
    port=$p.Port;vlan=$p.Vlan;ethernetDhcp=$false;note='Hash reference only; import, policy and server authorization require independent verification.'} | ConvertTo-Json -Depth 4
