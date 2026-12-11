param([Parameter(Mandatory)][string]$PayloadRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$api = Join-Path $PayloadRoot 'api\Kermaria.ControlApi.dll'
$digest = (Get-FileHash -LiteralPath $api -Algorithm SHA256).Hash
if ($digest -cne 'DC59821531D078A2166B64DDD9B039378DE68E925EF8A3C7366270EE253D6A72') {
    throw '1.0.66 assembly pin differs.'
}
$signature = Get-AuthenticodeSignature -LiteralPath $api
if ($signature.Status -ne 'Valid' -or
    $signature.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034') {
    throw 'Unexpected signature on 1.0.66 assembly.'
}
$assembly = [Reflection.Assembly]::LoadFrom($api)
$runtime = $assembly.GetType('WindowsLocalIpsecRuntime', $true)
$intentType = $runtime.GetNestedType('Intent', [Reflection.BindingFlags]::NonPublic)
$guard = $assembly.GetType('WindowsSiteTransitGuard', $true)
$guardIntentType = $guard.GetNestedType('Intent', [Reflection.BindingFlags]::NonPublic)
$intentConstructor = $intentType.GetConstructor([type[]]@([string], [string], [string], [string], [bool], [string]))
$guardConstructor = $guardIntentType.GetConstructor([type[]]@([string], [string], [string], [string], [string], [guid], [guid], [guid]))
$flags = [Reflection.BindingFlags]'Static,NonPublic'
$parse = $runtime.GetMethod('Parse', $flags)
$buildInitiation = $runtime.GetMethod('InitiationArguments', $flags)
$planGuard = $guard.GetMethod('Plan', $flags)

function New-FixtureProfile([string]$Local, [string]$Peer, [string]$LocalSelector, [string]$RemoteSelector) {
    $raw = ([ordered]@{
        tunnel_id = 'p5-win'
        local_address = $Local
        remote_endpoint = $Peer
        wan_interface = 'KvpP5Wan'
        ike_version = 'ikev1'
        request_id_base = 4211
        authentication = @{type = 'pre_shared_key'; credential = 'fixture-reference-only'}
        network = @{mode = 'policy_based'}
        local_subnets = @($LocalSelector)
        remote_subnets = @($RemoteSelector)
        profile = @{mode = 'auto'}
    }) | ConvertTo-Json -Compress -Depth 6
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($raw))).ToLowerInvariant()
    $intent = $intentConstructor.Invoke([object[]]@('p5-win', [string]$hash, [string]$raw, $null, $true, 'p5-win-fixture'))
    $profile = $parse.Invoke($null, [object[]]@($intent.PSObject.BaseObject, $false, $true))
    $initiate = @($buildInitiation.Invoke($null, [object[]]@($profile.PSObject.BaseObject)))

    foreach ($line in 'version = 1','aggressive = no','auth = psk','mode = tunnel','start_action = none',
        "local_addrs = $Local","remote_addrs = $Peer","id = $Local","id = $Peer",
        "local_ts = $LocalSelector","remote_ts = $RemoteSelector",'proposals = aes256-sha256-modp2048',
        'esp_proposals = aes256-sha256-modp2048') {
        if ($profile.Connections -notmatch ('(?m)^[ \t]*' + [regex]::Escape($line) + '[ \t\r]*$')) {
            throw "Unexpected rendered profile for $Local at $line."
        }
    }
    if ($profile.LocalId -cne $Local -or $profile.RemoteId -cne $Peer -or
        $profile.LocalIkePort -ne 500 -or $profile.LocalNatTPort -ne 4500 -or -not $profile.RequiresForwarding -or
        ($initiate -join ' ') -cne '--initiate --ike kvp-p5-win --child kvp-p5-win-net-1 --timeout 5') {
        throw "Unexpected profile semantics for $Local."
    }
    $guardIntent = $guardConstructor.Invoke([object[]]@('p5-win-fixture', 'p5-win', $hash,
        $LocalSelector, $RemoteSelector, [guid]::NewGuid(), [guid]::NewGuid(), [guid]::NewGuid()))
    $rules = @($planGuard.Invoke($null, [object[]]@($guardIntent.PSObject.BaseObject)))
    if ($rules.Count -ne 2 -or $rules[0].Source -ne $rules[1].Destination -or
        $rules[1].Source -ne $rules[0].Destination -or $rules[0].Sublayer -eq $rules[1].Sublayer) {
        throw "Unexpected mirrored guard plan for $Local."
    }
    [ordered]@{ local = $Local; peer = $Peer; localSelector = $LocalSelector; remoteSelector = $RemoteSelector
        hash = $hash; ikePorts = @($profile.LocalIkePort, $profile.LocalNatTPort); profile = $profile.Connections
        initiation = $initiate; guardRulesPlanned = $rules.Count; forwardingRequired = $profile.RequiresForwarding }
}

$a = New-FixtureProfile '10.245.230.3' '10.245.230.4' '10.245.233.0/24' '10.245.232.0/24'
$b = New-FixtureProfile '10.245.230.4' '10.245.230.3' '10.245.232.0/24' '10.245.233.0/24'
if ($a.hash -ceq $b.hash) { throw 'Independent gateway grants must be bound to separate hashes.' }
[ordered]@{ scope = 'OFFLINE_EXACT_SIGNED_MANAGED_BINARY'; binarySha256 = $digest
    signer = $signature.SignerCertificate.Thumbprint; gatewayA = $a; gatewayB = $b
    saObserved = $false; networkOrWfpOpened = $false; fixtureValuesAreReservedAddresses = $false } |
    ConvertTo-Json -Depth 8
