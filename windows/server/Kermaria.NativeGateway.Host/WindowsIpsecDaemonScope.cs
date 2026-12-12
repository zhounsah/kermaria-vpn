using System.Diagnostics;
using System.Management;
using System.Net;
using System.Security.Cryptography;
using Kermaria.Agent;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

/// <summary>Verifies that the registered daemon owns the intended private IKE listeners.</summary>
internal sealed class WindowsIpsecDaemonScope : IDisposable
{
    private readonly WindowsIpsecRegistration registration;
    private readonly IPAddress endpoint;
    private readonly FileStream pinnedImage;
    private readonly FileStream? pinnedWintun;

    internal WindowsIpsecDaemonScope(WindowsIpsecRegistration registration, IPAddress endpoint)
    {
        this.registration = registration;
        this.endpoint = endpoint;
        string binary = Path.GetFullPath(registration.DaemonExecutable);
        string socket = Path.GetFullPath(registration.ViciSocket);
        if (!string.Equals(Path.GetDirectoryName(binary), Path.GetDirectoryName(socket), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("VICI must be in the registered daemon directory.");
        HostStateSecurity.PrivatePath(binary, false);
        HostStateSecurity.PrivatePath(Path.GetDirectoryName(socket)!, true);
        pinnedImage = new FileStream(binary, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(pinnedImage), Convert.FromHexString(registration.DaemonSha256)))
                throw new UnauthorizedAccessException("Windows IPsec daemon image hash differs from the registration.");
            if (registration.Ikev2ManagedProvider)
            {
                HostStateSecurity.PrivatePath(registration.WintunLibrary, false);
                pinnedWintun = new FileStream(registration.WintunLibrary, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (!string.Equals(registration.WintunSha256, WintunDevice.OfficialAmd64Sha256, StringComparison.OrdinalIgnoreCase) ||
                    !CryptographicOperations.FixedTimeEquals(SHA256.HashData(pinnedWintun), Convert.FromHexString(registration.WintunSha256)))
                    throw new UnauthorizedAccessException("The IKEv2 Wintun library is not the pinned distribution.");
            }
            EnsureReady();
        }
        catch { Dispose(); throw; }
    }

    internal static void RequireRrasInactive()
    {
        using var manager = new ManagementObjectSearcher("SELECT State FROM Win32_Service WHERE Name='RemoteAccess'");
        using var rows = manager.Get();
        foreach (ManagementObject row in rows)
            using (row)
                if (!string.Equals((string?)row["State"], "Stopped", StringComparison.Ordinal))
                    throw new UnauthorizedAccessException("Stop the existing RRAS role before enabling native Windows L2TP.");
    }

    internal void EnsureReady()
    {
        if (!registration.Ikev2ManagedProvider)
            RequireRrasInactive();
        if (!File.Exists(registration.ViciSocket))
            throw new UnauthorizedAccessException("The local Windows IPsec control socket is absent.");
        using var manager = new ManagementObjectSearcher(
            $"SELECT State, ProcessId FROM Win32_Service WHERE Name='{registration.DaemonService}'");
        using var rows = manager.Get();
        uint pid = 0;
        foreach (ManagementObject row in rows)
        {
            using (row)
            {
                if (pid != 0 || !string.Equals((string?)row["State"], "Running", StringComparison.Ordinal) ||
                    row["ProcessId"] is not uint active || active == 0 || active > int.MaxValue)
                    throw new UnauthorizedAccessException("The registered Windows IPsec service is not running.");
                pid = active;
            }
        }

        if (pid == 0) throw new UnauthorizedAccessException("The Windows IPsec service is absent.");
        using var process = Process.GetProcessById((int)pid);
        if (process.HasExited || !string.Equals(process.MainModule?.FileName,
                Path.GetFullPath(registration.DaemonExecutable), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("The active process is not the registered Windows IPsec service.");
        if (registration.Ikev2ManagedProvider && !process.Modules.Cast<ProcessModule>().Any(module =>
                string.Equals(module.FileName, Path.GetFullPath(registration.WintunLibrary), StringComparison.OrdinalIgnoreCase)))
            throw new UnauthorizedAccessException("The managed IKEv2 provider has not loaded the approved Wintun library.");
        var sockets = ReadUdpBindings();
        if (!registration.Ikev2ManagedProvider && sockets.Any(binding => binding.Port == 1701 && binding.Owner != (uint)Environment.ProcessId &&
                (binding.Address.Equals(endpoint) || binding.Address.Equals(IPAddress.Any) || binding.Address.Equals(IPAddress.IPv6Any))))
            throw new UnauthorizedAccessException("UDP 1701 is already held by a different Windows process.");
        if (!HasExclusiveIkeListeners(sockets, pid, endpoint, 500, 4500))
            throw new UnauthorizedAccessException("The Windows IPsec service does not bind both IKE ports exclusively to the approved address.");
        if (process.HasExited) throw new UnauthorizedAccessException("The Windows IPsec service stopped during inspection.");
    }

    internal static bool HasExclusiveIkeListeners(IEnumerable<UdpBinding> sockets, uint pid, IPAddress endpoint, ushort ike, ushort nat)
    {
        var bindings = sockets.ToArray();
        var listeners = bindings.Where(binding => binding.Owner == pid).ToArray();
        return listeners.Length == 2 && listeners.All(binding => binding.Address.Equals(endpoint)) &&
            listeners.Select(binding => binding.Port).ToHashSet().SetEquals(new ushort[] { ike, nat }) &&
            !bindings.Any(binding => binding.Owner != pid && (binding.Port == ike || binding.Port == nat) &&
                CompetesForIpv4(binding.Address, endpoint));
    }

    private static bool CompetesForIpv4(IPAddress bindAddress, IPAddress endpoint)
    {
        if (bindAddress.IsIPv4MappedToIPv6) bindAddress = bindAddress.MapToIPv4();
        return bindAddress.Equals(endpoint) || bindAddress.Equals(IPAddress.Any) || bindAddress.Equals(IPAddress.IPv6Any);
    }

    internal sealed record UdpBinding(IPAddress Address, ushort Port, uint Owner);

    internal static List<UdpBinding> ReadUdpBindings() => WindowsUdpEndpointOwners.Read()
        .Select(binding => new UdpBinding(binding.Address, binding.Port, binding.ProcessId)).ToList();

    public void Dispose()
    {
        pinnedWintun?.Dispose();
        pinnedImage.Dispose();
    }
}
