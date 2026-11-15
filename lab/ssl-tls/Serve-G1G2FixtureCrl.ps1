param([Parameter(Mandatory)][string]$Directory,[Parameter(Mandatory)][string]$Address,[Parameter(Mandatory)][int]$Port)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -notlike 'KVP-*' -or $Port -lt 1 -or $Port -gt 65535){throw 'ISOLATED_LAB_ONLY'}
$listener=[Net.HttpListener]::new()
$listener.Prefixes.Add("http://${Address}:${Port}/")
$listener.Start()
try {
    while(!(Test-Path -LiteralPath (Join-Path $Directory 'stop-crl'))){
        $pending=$listener.GetContextAsync()
        while(!$pending.Wait(200)){if(Test-Path -LiteralPath (Join-Path $Directory 'stop-crl')){return}}
        $context=$pending.Result
        try {
            if($context.Request.HttpMethod -ne 'GET' -or $context.Request.RawUrl -ne '/ca.crl'){$context.Response.StatusCode=404}
            else {$bytes=[IO.File]::ReadAllBytes((Join-Path $Directory 'ca.crl'));$context.Response.ContentType='application/pkix-crl';$context.Response.ContentLength64=$bytes.Length;$context.Response.OutputStream.Write($bytes,0,$bytes.Length)}
        } finally {$context.Response.Close()}
    }
} finally {$listener.Close()}
