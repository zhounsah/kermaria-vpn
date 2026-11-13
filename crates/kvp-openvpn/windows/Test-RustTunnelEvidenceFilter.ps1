# Régression de la collecte réelle : le marqueur tls13 contient des chiffres.
$ErrorActionPreference='Stop'
$errors=$null;$tokens=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Invoke-RustTunnelLab.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Runner syntax errors'}
$patterns=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.StringConstantExpressionAst] -and $node.Value.StartsWith('^LAB_ONLY ') -and $node.Value.EndsWith('$')},$true))
if($patterns.Count -ne 2){throw 'Expected both primary and replay marker filters'}
$ready='LAB_ONLY tls13=true aes256gcm=true backend_state_observed=true product_connected=false'
if($ready -match '^LAB_ONLY [a-z_]+=[a-zA-Z0-9_= .]+$'){throw 'Historical regression fixture is invalid'}
foreach($pattern in $patterns){
    foreach($valid in $ready,'LAB_ONLY observation=true state_connected=true state_epoch=1793964043 tls13=true','LAB_ONLY stopped=true reaped=true product_connected=false','LAB_ONLY rust_tunnel=failed error=AlreadyExists'){
        if($valid -notmatch $pattern.Value){throw 'Expected structured public evidence was filtered out'}
    }
    foreach($invalid in 'not a LAB marker','LAB_ONLY key=C:\private\key.pem','LAB_ONLY x=raw:backend-output',"LAB_ONLY x=ok`nraw backend"){
        if($invalid -match $pattern.Value){throw 'Unstructured or path-bearing evidence was accepted'}
    }
}
'PASS: both evidence filters preserve tls13 marker and reject unstructured output'
