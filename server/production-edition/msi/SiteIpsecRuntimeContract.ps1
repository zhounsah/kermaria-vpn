function Assert-SiteIpsecOwnedTunnelContract {
    param([Parameter(Mandatory)][System.IO.Stream]$Daemon)

    $reader = [System.IO.StreamReader]::new($Daemon, [System.Text.Encoding]::ASCII, $false, 4096, $true)
    try {
        $setting = '%s.plugins.kernel-wfp.owned_tunnel_provider' + [char]0
        if ($reader.ReadToEnd().IndexOf($setting, [System.StringComparison]::Ordinal) -lt 0) {
            throw 'Site IPsec daemon is missing the owned_tunnel_provider contract.'
        }
    } finally {
        $reader.Dispose()
    }
}
