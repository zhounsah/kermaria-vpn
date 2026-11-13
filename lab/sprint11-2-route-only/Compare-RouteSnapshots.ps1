# Lecture seule : compare les trois sorties GetIpForwardTable du même invité.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Before,
    [Parameter(Mandatory)][string]$Connected,
    [Parameter(Mandatory)][string]$Disconnected,
    [Parameter(Mandatory)][string]$SignedPrefix,
    [Parameter(Mandatory)][string]$SignedNextHop,
    [Parameter(Mandatory)][ValidateRange(1,2147483647)][int]$InterfaceIndex
)
$ErrorActionPreference = 'Stop'
function Read-Snapshot([string]$path) {
    $item = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if ($item.Mode -cne 'LAB_ONLY_READ_ONLY' -or $item.Api -cne 'GetIpForwardTable' -or
        [string]::IsNullOrWhiteSpace($item.Computer) -or $null -eq $item.Routes) {
        throw "Instantané invalide : $path"
    }
    return $item
}
function Key-Route($route) {
    $fields = @('Destination','Mask','NextHop','InterfaceIndex','Policy','Type','Protocol',
        'NextHopAs','Metric1','Metric2','Metric3','Metric4','Metric5')
    foreach ($field in $fields) {
        if ($null -eq $route.$field) { throw "Champ de route manquant : $field" }
    }
    return ($fields | ForEach-Object { [string]$route.$_ }) -join '|'
}
function Counts($routes) {
    $counts = @{}
    foreach ($route in $routes) {
        $key = Key-Route $route
        if (-not $counts.ContainsKey($key)) { $counts[$key] = 0 }
        $counts[$key]++
    }
    return $counts
}
$parts = $SignedPrefix.Split('/')
$ip = $null
$hop = $null
$bits = 0
if ($parts.Count -ne 2 -or -not [Net.IPAddress]::TryParse($parts[0],[ref]$ip) -or
    $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
    -not [int]::TryParse($parts[1],[ref]$bits) -or $bits -lt 1 -or $bits -gt 32 -or
    -not [Net.IPAddress]::TryParse($SignedNextHop,[ref]$hop) -or
    $hop.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
    throw 'Préfixe ou passerelle signée invalide'
}
$mask = [byte[]](0,0,0,0)
for ($i=0; $i -lt $bits; $i++) { $mask[[int][math]::Floor($i/8)] = $mask[[int][math]::Floor($i/8)] -bor (0x80 -shr ($i % 8)) }
$maskText = ([Net.IPAddress]::new($mask)).ToString()
if ($SignedPrefix -cne ($ip.ToString() + '/' + $bits)) { throw 'Préfixe non canonique' }
for ($i=0; $i -lt 4; $i++) {
    if (($ip.GetAddressBytes()[$i] -band $mask[$i]) -ne $ip.GetAddressBytes()[$i]) { throw 'Préfixe non canonique' }
}
$before = Read-Snapshot $Before
$connected = Read-Snapshot $Connected
$disconnected = Read-Snapshot $Disconnected
if ($before.Computer -cne $connected.Computer -or $before.Computer -cne $disconnected.Computer) {
    throw 'Instantanés de machines différentes'
}
$a = Counts $before.Routes
$b = Counts $connected.Routes
$c = Counts $disconnected.Routes
$expected = @($connected.Routes | Where-Object {
    $_.Destination -ceq $ip.ToString() -and $_.Mask -ceq $maskText -and
    $_.NextHop -ceq $hop.ToString() -and $_.InterfaceIndex -eq $InterfaceIndex
})
if ($expected.Count -ne 1) { throw 'Route cible absente ou dupliquée après connexion' }
$targetKey = Key-Route $expected[0]
if (@($before.Routes | Where-Object { $_.Destination -ceq $ip.ToString() -and $_.Mask -ceq $maskText }).Count -ne 0) {
    throw 'Préfixe cible déjà présent avant connexion'
}
foreach ($key in (@($a.Keys) + @($b.Keys) + @($c.Keys) | Sort-Object -Unique)) {
    $beforeCount = if ($a.ContainsKey($key)) { $a[$key] } else { 0 }
    $connectedCount = if ($b.ContainsKey($key)) { $b[$key] } else { 0 }
    $disconnectedCount = if ($c.ContainsKey($key)) { $c[$key] } else { 0 }
    $delta = if ($key -ceq $targetKey) { 1 } else { 0 }
    if ($connectedCount -ne ($beforeCount + $delta) -or $disconnectedCount -ne $beforeCount) {
        throw 'Une autre route a changé ou la route cible ne revient pas à la baseline'
    }
}
[pscustomobject]@{
    Verdict='ROUTE_TABLE_DIFF_OK'
    Computer=$before.Computer
    SignedPrefix=$SignedPrefix
    NextHop=$SignedNextHop
    InterfaceIndex=$InterfaceIndex
    BeforeCount=@($before.Routes).Count
    ConnectedCount=@($connected.Routes).Count
    DisconnectedCount=@($disconnected.Routes).Count
} | ConvertTo-Json
