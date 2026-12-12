# Local fixture only, PowerShell 7.4+ with .NET 8+. No TAP device is opened.
#Requires -Version 7.4
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '../../windows/client/Kermaria.Agent/TapWindows6FrameTransport.cs'
$fixture = @'
public static class TapFrameCost
{
    private const int Loops = 10_000;

    public static object Sample(int size, bool receive, int pass)
    {
        byte[] frame = new byte[size];
        frame[0] = 2;
        frame[5] = 1;
        frame[6] = 2;
        frame[11] = 2;
        frame[12] = 0x88;
        frame[13] = 0xb5;
        int checks = 0;
        using var device = new MemoryStream((byte[])frame.Clone(), writable: true);
        var transport = new TapWindows6FrameTransport(device, () => { checks++; return true; }, leaveOpen: true);
        try
        {
            void One()
            {
                device.Position = 0;
                if (receive)
                {
                    var read = transport.ReceiveAsync(CancellationToken.None);
                    if (!read.IsCompletedSuccessfully || !frame.AsSpan().SequenceEqual(read.Result))
                        throw new InvalidDataException("A synchronous, identical frame was expected.");
                }
                else
                {
                    var write = transport.SendAsync(frame, CancellationToken.None);
                    if (!write.IsCompletedSuccessfully)
                        throw new InvalidDataException("A synchronous write was expected.");
                    write.GetAwaiter().GetResult();
                    if (device.Position != size)
                        throw new InvalidDataException("Incomplete TAP fixture write.");
                }
            }

            for (int i = 0; i < 500; i++) One();
            checks = 0;
            long allocated = GC.GetAllocatedBytesForCurrentThread();
            long start = Stopwatch.GetTimestamp();
            for (int i = 0; i < Loops; i++) One();
            long ticks = Stopwatch.GetTimestamp() - start;
            long bytes = GC.GetAllocatedBytesForCurrentThread() - allocated;
            if (checks != Loops * 2) throw new InvalidDataException("Authorization checks differ.");
            return new
            {
                pass,
                frameBytes = size,
                operation = receive ? "ReceiveAsync" : "SendAsync",
                frames = Loops,
                authorizationChecks = checks,
                allocatedBytesPerFrame = (double)bytes / Loops,
                nsPerFrame = (double)ticks * 1_000_000_000 / Stopwatch.Frequency / Loops
            };
        }
        finally
        {
            transport.DisposeAsync().GetAwaiter().GetResult();
        }
    }
}
'@
# Compile the actual client source and this private fixture into one in-memory assembly.
$imports = 'using System; using System.Diagnostics; using System.IO; using System.Threading; using System.Threading.Tasks;'
$unit = @($imports, (Get-Content -LiteralPath $source -Raw), $fixture) -join [Environment]::NewLine
Add-Type -TypeDefinition $unit -CompilerOptions '/optimize+'
foreach ($pass in 1..5) {
    foreach ($size in 60, 1514) {
        [Kermaria.Agent.TapFrameCost]::Sample($size, $true, $pass)
        [Kermaria.Agent.TapFrameCost]::Sample($size, $false, $pass)
    }
}
