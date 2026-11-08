[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('STATUS','STOP')][string]$Command)
$pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'KermariaVpnQuicL3Active.Admin', [System.IO.Pipes.PipeDirection]::InOut)
try {
    $pipe.Connect(5000)
    $writer = [System.IO.StreamWriter]::new($pipe, [System.Text.UTF8Encoding]::new($false), 128, $true); $writer.AutoFlush = $true; $writer.NewLine = "`n"
    $reader = [System.IO.StreamReader]::new($pipe, [System.Text.Encoding]::UTF8, $false, 128, $true)
    $nonce = $reader.ReadLine()
    if ($nonce -cnotmatch '^[0-9A-F]{64}$') { throw 'Challenge invalide.' }
    $writer.WriteLine("$Command $nonce $([guid]::NewGuid().ToString('D'))"); $reader.ReadLine()
} finally { $pipe.Dispose() }
