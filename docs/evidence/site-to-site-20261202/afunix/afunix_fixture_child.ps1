param([string]$Role,[string]$SocketPath)
$ErrorActionPreference='Stop'
$socket=[System.Net.Sockets.Socket]::new([System.Net.Sockets.AddressFamily]::Unix,[System.Net.Sockets.SocketType]::Stream,[System.Net.Sockets.ProtocolType]::Unspecified)
try {
    if($Role -ceq 'bound'){$socket.Bind([System.Net.Sockets.UnixDomainSocketEndPoint]::new($SocketPath));$socket.Listen(1)}
    elseif($Role -cne 'other'){throw 'INVALID_FIXTURE_ROLE'}
    [Console]::Out.WriteLine((@{pid=$PID;socket_handle=$socket.SafeHandle.DangerousGetHandle().ToInt64();role=$Role}|ConvertTo-Json -Compress))
    [Console]::Out.Flush();[void][Console]::In.ReadLine()
} finally {$socket.Dispose()}
