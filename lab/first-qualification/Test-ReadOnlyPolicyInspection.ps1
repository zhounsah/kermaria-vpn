[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if([IO.Path]::GetFileName($Executable) -cne 'kvp-server-tls-windows.exe'){throw 'Actual TLS component required'}
$dir=Join-Path $root ('.codex/first-qualification-public/'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir|Out-Null
$trust=Join-Path $root 'docs/evidence/certs90-g0-g8-20261114/public-trust'
$state=Join-Path $dir 'must-not-create-state';$secret=Join-Path $dir 'must-not-read-secret'
$base=Get-Content (Join-Path $trust 'policy.json') -Raw|ConvertFrom-Json
# Config fixture only: all identity/listener/private-material paths are absent.
# The actual signed PUBLIC rev2 is used unchanged; no key/grant fixture exists.
$config=[ordered]@{mode='ACTIVE_CANDIDATE';bind_ip='192.0.2.10';port=9443;allowed_peers=@('192.0.2.11');server_certificate_der=(Join-Path $dir 'unused-server.der');server_certificate_sha256=('a'*64);client_ca_der=(Join-Path $dir 'unused-ca.der');client_base_crl_der=(Join-Path $dir 'unused-base.crl');policy_document=(Join-Path $trust 'policy.json');policy_signature=(Join-Path $trust 'policy.sig');policy_public_key=(Join-Path $trust 'policy.pub');policy_organization=$base.organization_id;policy_state=$state;policy_journal_key=$secret;listeners_file=(Join-Path $dir 'must-not-create-listeners.json')}
$path=Join-Path $dir 'read-only-config.json';$config|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $path -Encoding utf8
$info=[Diagnostics.ProcessStartInfo]::new($Executable);$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
$info.ArgumentList.Add('--check-policy');$info.ArgumentList.Add($path)
$child=[Diagnostics.Process]::Start($info)
try{$out=$child.StandardOutput.ReadToEndAsync();$err=$child.StandardError.ReadToEndAsync();if(-not $child.WaitForExit(10000)){$child.Kill($true);throw 'Public inspection timeout'};$stdout=$out.GetAwaiter().GetResult();$stderr=$err.GetAwaiter().GetResult();if($child.ExitCode -eq 0 -or $stderr -notmatch 'politique'){throw 'Authentic expired LAB policy was not refused by the policy verifier'};if((Test-Path -LiteralPath $state) -or (Test-Path -LiteralPath $secret) -or (Test-Path (Join-Path $dir 'must-not-create-listeners.json'))){throw 'Read-only inspection touched state/listeners'}}finally{$child.Dispose()}
"PASS actual read-only Rust policy refusal with absent private-state/key/listener paths; no signer, journal, CNG or socket startup. Fixture retained: $dir"
