#requires -Version 5.1
param([Parameter(Mandatory)][string]$RequestPath)
# Requête JSON protégée et maintenue ouverte sans partage en écriture par l'appelant.
# L'appelant conserve le bail CreateNew ouvert et a déjà validé grants, UUID et certificats.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$state = $null
$statePath = $null
function Read-PinnedText([string]$path) {
    # Parent writer denies new writers. This reader must allow the already-open writer.
    $stream=[IO.FileStream]::new($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    $reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8,$true)
    try { $reader.ReadToEnd() } finally { $reader.Dispose() }
}
function Save-State {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($script:state | ConvertTo-Json -Depth 12 -Compress))
    $f = [IO.FileStream]::new($script:statePath, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::Read, 4096, [IO.FileOptions]::WriteThrough)
    try { $f.Write($bytes, 0, $bytes.Length); $f.Flush($true) } finally { $f.Dispose() }
}
function Step([string]$name, [scriptblock]$operation) {
    $script:state.Pending = $name; Save-State
    & $operation
    $script:state.Steps = @($script:state.Steps) + ($name + '/' + $r.InterfaceGuid)
    $script:state.Pending = ''; Save-State
}
function IpNumber([string]$value) {
    $ip = [Net.IPAddress]::Parse($value); $b = $ip.GetAddressBytes()
    if ($b.Length -ne 4 -or $ip.ToString() -cne $value) { throw 'IPv4 canonique requise' }
    return [uint64]$b[0] * 16777216 + [uint64]$b[1] * 65536 + [uint64]$b[2] * 256 + $b[3]
}
function Prefix([string]$value) {
    $parts = $value.Split('/'); if ($parts.Count -ne 2) { throw 'Préfixe invalide' }
    $n = IpNumber $parts[0]; $bits = [int]::Parse($parts[1])
    if ($bits -lt 0 -or $bits -gt 32 -or $parts[1] -cne [string]$bits) { throw 'Préfixe invalide' }
    $size = [uint64][Math]::Pow(2, 32 - $bits)
    if (($n % $size) -ne 0) { throw 'Préfixe non canonique' }
    return @($n, ($n + $size - 1))
}
function Exact-Interface {
    $a = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -eq $r.InterfaceIndex })
    if ($a.Count -ne 1 -or [guid]$a[0].InterfaceGuid -ne [guid]$r.InterfaceGuid -or
        $a[0].Name -cnotmatch '^KermariaGateway[A-Za-z0-9_-]{1,63}$') { throw 'Interface Wintun exacte non confirmée' }
    $device=@(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.GUID -and [guid]$_.GUID -eq [guid]$r.InterfaceGuid })
    $pnp='SWD\WINTUN\{'+([guid]$r.InterfaceGuid).ToString().ToUpperInvariant()+'}'
    if($device.Count -ne 1 -or $device[0].ServiceName -ine 'wintun' -or $device[0].PNPDeviceID -ine $pnp){throw 'Pilote Wintun lié au GUID non confirmé'}
    return $a[0]
}
function Nat-Snapshot { return @(Get-NetNat) }
function Owned-Nat {
    $all = @(Nat-Snapshot)
    if ($all.Count -ne 1 -or $all[0].Name -cne $r.NatName -or
        [string]$all[0].InternalIPInterfaceAddressPrefix -cne $r.PoolPrefix -or
        -not [bool]$all[0].Active -or
        [string]::IsNullOrEmpty([string]$all[0].InstanceID) -or
        [string]$all[0].InstanceID -cne [string]$script:state.NatInstanceId) { throw 'NAT absent, remplacé ou non possédé' }
    return $all[0]
}
try {
    if(-not [IO.Path]::IsPathRooted($RequestPath) -or $RequestPath.StartsWith('\\') -or (Get-Item -LiteralPath $RequestPath).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Fichier de requête invalide'}
    $r = (Read-PinnedText $RequestPath) | ConvertFrom-Json
    if ($r.Action -cnotin @('Prepare', 'Cleanup') -or [uint32]$r.InterfaceIndex -eq 0 -or
        [guid]$r.InterfaceGuid -eq [guid]::Empty -or $r.OwnerHash -cnotmatch '^[A-F0-9]{64}$' -or
        $r.NatName -cnotmatch '^KermariaGateway[A-Za-z0-9_-]{1,63}$') { throw 'Requête invalide' }
    $root = [IO.Path]::GetFullPath($r.OwnerDirectory).TrimEnd('\')
    if ($root -cne $r.OwnerDirectory -or $root.StartsWith('\\') -or -not [IO.Directory]::Exists($root)) { throw 'Répertoire propriétaire invalide' }
    if([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($RequestPath)) -cne $root){throw 'Requête hors du répertoire propriétaire'}
    for ($d = [IO.DirectoryInfo]::new($root); $null -ne $d; $d = $d.Parent) {
        if (($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Répertoire redirigé' }
    }
    $lease = Join-Path $root 'gateway.lease'; $statePath = Join-Path $root 'gateway-state.json'
    if ((Get-Item -LiteralPath $lease).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Bail redirigé' }
    if ((Read-PinnedText $lease) -cne $r.OwnerHash) { throw 'Bail propriétaire différent' }
    $pool = Prefix $r.PoolPrefix; $g = IpNumber $r.LocalGatewayIp; $c = IpNumber $r.PeerClientIp
    $private = (($pool[0] -ge 167772160 -and $pool[1] -le 184549375) -or
        ($pool[0] -ge 2886729728 -and $pool[1] -le 2887778303) -or ($pool[0] -ge 3232235520 -and $pool[1] -le 3232301055))
    if (-not $private -or $g -lt $pool[0] -or $g -gt $pool[1] -or $c -lt $pool[0] -or $c -gt $pool[1] -or
        [Math]::Floor($g / 4) -ne [Math]::Floor($c / 4) -or ($g % 4) -notin @(1, 2) -or ($c % 4) -notin @(1, 2) -or $g -eq $c) { throw 'Pool privé et paire /30 requis' }
    if ([IO.File]::Exists($statePath)) {
        if ((Get-Item -LiteralPath $statePath).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Journal redirigé' }
        $state = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json
        if ($state.Status -eq 'Clean' -and $r.Action -eq 'Prepare') { $state = $null }
        elseif ($state.OwnerHash -cne $r.OwnerHash -or $state.NatName -cne $r.NatName -or $state.PoolPrefix -cne $r.PoolPrefix -or
            $state.Status -ne 'Ready' -or $state.Pending -ne '') { $state = $null; throw 'Journal ambigu : quarantaine requise' }
    }
    if ($null -eq $state) {
        if ($r.Action -ne 'Prepare' -or @(Nat-Snapshot).Count -ne 0) { throw 'NAT préexistant non possédé ou journal absent' }
        $state = [pscustomobject]@{ OwnerHash=$r.OwnerHash; NatName=$r.NatName; PoolPrefix=$r.PoolPrefix; NatInstanceId=''; Status='Ready'; Pending=''; Steps=@(); Peers=@() }
    } else { $null = Owned-Nat }
    if ($r.Action -eq 'Prepare' -and @($state.Steps).Count -gt 1024) { throw 'Journal maximal atteint : renouvellement du bail requis' }
    $adapter = Exact-Interface
    $ipif = @(Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4)
    if ($ipif.Count -ne 1) { throw 'Interface IP ambiguë' }
    $peers = @($state.Peers); $peer = @($peers | Where-Object { $_.Guid -eq $r.InterfaceGuid -or $_.Index -eq $r.InterfaceIndex })
    if ($r.Action -eq 'Prepare') {
        if ($peer.Count -ne 0) { throw 'Interface déjà réservée' }
        if ($peers.Count -ge 128) { throw 'Nombre maximal de pairs atteint' }
        foreach ($p in $peers) {
            $a = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -eq $p.Index })
            $addresses = @(Get-NetIPAddress -InterfaceIndex $p.Index -AddressFamily IPv4)
            if ($a.Count -ne 1 -or [guid]$a[0].InterfaceGuid -ne [guid]$p.Guid -or $a[0].Name -cne $p.Alias -or
                $addresses.Count -ne 1 -or $addresses[0].IPAddress -cne $p.Address -or $addresses[0].PrefixLength -ne 30 -or
                [string](Get-NetIPInterface -InterfaceIndex $p.Index -AddressFamily IPv4).Forwarding -ne 'Enabled') { throw 'Pair possédé divergent' }
        }
        foreach ($route in @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore)) {
            if ($route.DestinationPrefix -eq '0.0.0.0/0') { continue }
            $range = Prefix $route.DestinationPrefix
            $owned = @($peers | Where-Object { $_.Index -eq $route.InterfaceIndex })
            if ($owned.Count -eq 1) {
                $base = [Math]::Floor((IpNumber $owned[0].Address) / 4) * 4
                if ($range[0] -ge $base -and $range[1] -le ($base + 3)) { continue }
            }
            if ($range[0] -le $pool[1] -and $range[1] -ge $pool[0]) { throw 'Pool recouvrant une route existante' }
        }
        if (@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -in @($r.LocalGatewayIp, $r.PeerClientIp) }).Count -gt 0 -or
            @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -eq $r.InterfaceIndex -and $_.IPAddress -notlike '169.254.*' }).Count -gt 0) { throw 'Interface ou adresses non vierges' }
        foreach ($p in $peers) { if ([Math]::Floor((IpNumber $p.Address) / 4) -eq [Math]::Floor($g / 4)) { throw 'Paire /30 déjà réservée' } }
        $p = [pscustomobject]@{ Index=[uint32]$r.InterfaceIndex; Guid=[string]$r.InterfaceGuid; Alias=[string]$adapter.Name; Address=[string]$r.LocalGatewayIp; Peer=[string]$r.PeerClientIp; Forwarding=[string]$ipif[0].Forwarding; Dhcp=[string]$ipif[0].Dhcp }
        $state.Peers = @($peers) + $p; Save-State
        Step 'AddressCreated' { $null = Exact-Interface; New-NetIPAddress -InterfaceIndex $r.InterfaceIndex -IPAddress $r.LocalGatewayIp -PrefixLength 30 -AddressFamily IPv4 -PolicyStore ActiveStore | Out-Null }
        Step 'ForwardingEnabled' { $null = Exact-Interface; Set-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -Forwarding Enabled -PolicyStore ActiveStore }
        if ($peers.Count -eq 0) {
            Step 'NatCreated' {
                if (@(Nat-Snapshot).Count -ne 0) { throw 'NAT apparu pendant la préparation' }
                $n = New-NetNat -Name $r.NatName -InternalIPInterfaceAddressPrefix $r.PoolPrefix
                $state.NatInstanceId = [string]$n.InstanceID
            }
        }
        $null = Owned-Nat
        for ($attempt = 0; $attempt -lt 30; $attempt++) {
            $addresses = @(Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4)
            if ($addresses.Count -eq 1 -and [string]$addresses[0].AddressState -eq 'Preferred') { break }
            Start-Sleep -Milliseconds 100
        }
        if ($addresses.Count -ne 1 -or $addresses[0].IPAddress -cne $r.LocalGatewayIp -or $addresses[0].PrefixLength -ne 30 -or
            [string]$addresses[0].AddressState -ne 'Preferred' -or
            [string](Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4).Forwarding -ne 'Enabled') { throw 'Configuration native non confirmée' }
    } else {
        if ($peer.Count -ne 1 -or $peer[0].Guid -cne $r.InterfaceGuid -or $peer[0].Index -ne $r.InterfaceIndex -or
            $peer[0].Address -cne $r.LocalGatewayIp -or $peer[0].Peer -cne $r.PeerClientIp -or $peer[0].Alias -cne $adapter.Name -or
            [string]$ipif[0].Forwarding -ne 'Enabled') { throw 'Propriété interface divergente' }
        $addresses = @(Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4)
        if ($addresses.Count -ne 1 -or $addresses[0].IPAddress -cne $peer[0].Address -or $addresses[0].PrefixLength -ne 30) { throw 'Adresse remplacée ou ambiguë' }
        if ($peers.Count -eq 1) { Step 'NatRemoved' { $n = Owned-Nat; $n | Remove-NetNat -Confirm:$false } }
        Step 'AddressRemoved' { $null = Exact-Interface; Remove-NetIPAddress -InterfaceIndex $r.InterfaceIndex -IPAddress $r.LocalGatewayIp -PrefixLength 30 -PolicyStore ActiveStore -Confirm:$false }
        Step 'ForwardingRestored' { $null = Exact-Interface; Set-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -Forwarding $peer[0].Forwarding -PolicyStore ActiveStore }
        Step 'DhcpRestored' { $null = Exact-Interface; Set-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -Dhcp $peer[0].Dhcp -PolicyStore ActiveStore }
        if (@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -eq $r.InterfaceIndex -and $_.IPAddress -eq $r.LocalGatewayIp }).Count -ne 0 -or
            [string](Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4).Forwarding -ne $peer[0].Forwarding -or
            [string](Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4).Dhcp -ne $peer[0].Dhcp) { throw 'Retour arrière non confirmé' }
        if ($peers.Count -eq 1) { if (@(Nat-Snapshot).Count -ne 0) { throw 'NAT résiduel ou étranger' } } else { $null = Owned-Nat }
        $state.Peers = @($peers | Where-Object { $_.Guid -cne $r.InterfaceGuid })
        if (@($state.Peers).Count -eq 0) { $state.Status = 'Clean' }
    }
    Save-State
    [Console]::Out.WriteLine(($state | Select-Object Status, OwnerHash, NatName, PoolPrefix, Pending, Steps | ConvertTo-Json -Depth 8 -Compress))
    exit 0
} catch {
    if ($null -ne $state) { try { $state.Status = 'Quarantine'; Save-State } catch {} }
    [Console]::Out.WriteLine((@{Status='Quarantine';Code='native_network_operation_refused';ErrorType=$_.Exception.GetType().Name;ErrorId=$_.FullyQualifiedErrorId}|ConvertTo-Json -Compress))
    exit 1
}
