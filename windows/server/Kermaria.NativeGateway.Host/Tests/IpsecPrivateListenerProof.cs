using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using Kermaria.NativeGateway.Host;
using Kermaria.ServerTls;

internal static class IpsecPrivateListenerProof
{
    internal const ushort Ike = 55424, Nat = 55425;

    internal static async Task RunAsync(string directory, string expectedImage, IPAddress endpoint, CancellationToken token)
    {
        string executable = Path.Combine(directory, "charon-svc.exe");
        string configuration = Path.Combine(directory, "isolated-listener.conf");
        string socket = Path.Combine(directory, "isolated-listener.sock");
        if (File.Exists(socket)) throw new IOException("Fixture control socket already exists.");
        using var image = new FileStream(executable, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(image), Convert.FromHexString(expectedImage)))
            throw new UnauthorizedAccessException("The private listener candidate image does not match its fixture pin.");
        if (WindowsIpsecDaemonScope.ReadUdpBindings().Any(row => row.Port is Ike or Nat))
            throw new UnauthorizedAccessException("A fixture UDP port is already in use.");

        using (var file = new StreamWriter(new FileStream(configuration, FileMode.CreateNew, FileAccess.Write, FileShare.None)))
        {
            file.WriteLine($$"""
                charon-svc {
                  port = {{Ike}}
                  port_nat_t = {{Nat}}
                  load = nonce random openssl x509 pubkey pem pkcs1 pkcs8 revocation constraints kernel-wfp kernel-iph socket-win vici counters
                  plugins {
                    socket-win {
                      private_bind_address = {{endpoint}}
                    }
                    kernel-wfp {
                      isolated_probe = yes
                    }
                    vici {
                      socket = unix://{{socket.Replace('\\', '/')}}
                    }
                  }
                }
                """);
        }

        using var job = Job.Create();
        using var guard = IpsecFixtureDeny.Open();
        Process? candidate = null;
        try
        {
            var start = new ProcessStartInfo(executable)
            {
                WorkingDirectory = directory, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            start.Environment["STRONGSWAN_CONF"] = configuration;
            guard.KeepUntilStopped();
            candidate = Process.Start(start) ?? throw new IOException("The private listener candidate could not start.");
            Job.Assign(job, candidate);
            var output = candidate.StandardOutput.ReadToEndAsync(token);
            var errors = candidate.StandardError.ReadToEndAsync(token);
            uint pid = checked((uint)candidate.Id);
            WindowsIpsecDaemonScope.UdpBinding[] listeners = [];
            for (int attempt = 0; attempt < 90; attempt++)
            {
                token.ThrowIfCancellationRequested();
                if (candidate.HasExited) throw new IOException($"Listener exited ({candidate.ExitCode}). {await errors}");
                listeners = WindowsIpsecDaemonScope.ReadUdpBindings().Where(row => row.Owner == pid).ToArray();
                if (listeners.Any(row => !row.Address.Equals(endpoint) || row.Port is not (Ike or Nat)))
                    throw new UnauthorizedAccessException("A candidate UDP socket is outside the isolated endpoint.");
                if (File.Exists(socket) && WindowsIpsecDaemonScope.HasExclusiveIkeListeners(listeners, pid, endpoint, Ike, Nat))
                {
                    guard.Verify();
                    Console.WriteLine($"PASS Windows IPsec candidate bound only {endpoint} UDP {Ike}/{Nat} under the fixture WFP block.");
                    return;
                }
                await Task.Delay(100, token);
            }
            await StopAsync(candidate);
            throw new IOException($"The expected private listeners were not observed. UDP={listeners.Length} VICI={File.Exists(socket)}. {await output} {await errors}");
        }
        finally
        {
            try
            {
                if (candidate is not null)
                {
                    await StopAsync(candidate);
                    job.Dispose();
                    guard.ConfirmStopped();
                }
            }
            finally { candidate?.Dispose(); }
        }
    }

    private static async Task StopAsync(Process candidate)
    {
        if (!candidate.HasExited) candidate.Kill(entireProcessTree: true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        await candidate.WaitForExitAsync(timeout.Token);
    }
}
