using System.Management;
using System.Net;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.NetworkAccess;
using Kermaria.NativeGateway.Policy;

namespace Kermaria.NativeGateway.Host;

internal static class HostConfiguration
{
    public const string Schema = "kermaria-native-gateway-runtime-v1";
    internal static NativeGatewayRuntimeConfig Read(string path)
    {
        HostStateSecurity.PrivatePath(path, false);
        var config = StrictJson.Read<NativeGatewayRuntimeConfig>(File.ReadAllBytes(path)); Validate(config); return config;
    }
    internal static NativePolicyPlan Plan(NativeGatewayRuntimeConfig c)
    {
        var pools = ConfiguredPools(c).ToArray();
        return new(pools.Select(p => Ipv4Prefix.Parse(p.Prefix)), c.ExistingReservations.Select(Ipv4Prefix.Parse),
            pools.Select(p => Ipv4Prefix.Parse(p.Gateway + "/32")));
    }

    internal static bool HasRasPool(NativeGatewayRuntimeConfig c) =>
        c.RasPoolPrefix != "" || c.RasGatewayIp != "" || c.RasFirstClientIp != "" || c.RasLastClientIp != "";

    private static bool HasWireGuardSettings(NativeGatewayRuntimeConfig c) =>
        c.WireGuardPoolPrefix != "" || c.WireGuardGatewayIp != "" || c.WireGuardFirstClientIp != "" || c.WireGuardLastClientIp != "" ||
        c.WireGuardListenPort != 0 || c.WireGuardLibraryPath != "" || c.WireGuardLibrarySha256 != "" ||
        c.WireGuardToolPath != "" || c.WireGuardToolSha256 != "";

    private static IEnumerable<(string Prefix, string Gateway, string First, string Last)> ConfiguredPools(NativeGatewayRuntimeConfig c)
    {
        // Preserve the baseline for existing configurations that explicitly reserve both pools.
        if (!WireGuardOnly(c) || HasRasPool(c))
            yield return (c.RasPoolPrefix, c.RasGatewayIp, c.RasFirstClientIp, c.RasLastClientIp);
        if (AllowsProtocol(c, "wireguard") || HasWireGuardSettings(c))
            yield return (c.WireGuardPoolPrefix, c.WireGuardGatewayIp, c.WireGuardFirstClientIp, c.WireGuardLastClientIp);
    }
    // A Web selection on a mixed host does not change the provisioned transport.
    internal static bool WireGuardOnly(NativeGatewayRuntimeConfig config) =>
        config.WindowsIpsecRegistrationSha256 is null && config.EnabledProtocols is ["wireguard"];

    internal static bool OpenVpnOnly(NativeGatewayRuntimeConfig config) =>
        ManagedNativeContract.OpenVpnCandidateBuild && config.OpenVpnRegistrationSha256 is not null &&
        config.EnabledProtocols is ["openvpn"];

    internal static bool UsesRras(NativeGatewayRuntimeConfig config) =>
        config.WindowsIpsecRegistrationSha256 is null && !WireGuardOnly(config) && !OpenVpnOnly(config);

    internal static bool AllowsProtocol(NativeGatewayRuntimeConfig config, string protocol) =>
        protocol == "openvpn" ? OpenVpnOnly(config) :
        ManagedNativeContract.Protocol(protocol) &&
        (config.EnabledProtocols is null || config.EnabledProtocols.Contains(protocol, StringComparer.Ordinal));

    // The protocol allowlist governs new admissions. It does not change the pools, identities or WFP baseline.
    internal static string StateDigest(NativeGatewayRuntimeConfig config) =>
        Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
            config with { EnabledProtocols = null }, ManagedNativeContract.Json)));

    internal static void Validate(NativeGatewayRuntimeConfig c)
    {
        if (c.EnabledProtocols is { } protocols &&
            (protocols.Length > 3 || protocols.Any(p => !ManagedNativeContract.Protocol(p)) ||
             protocols.Distinct(StringComparer.Ordinal).Count() != protocols.Length))
            throw new InvalidDataException("Liste de protocoles natifs invalide.");
        bool requestsOpenVpn = c.EnabledProtocols?.Contains("openvpn", StringComparer.Ordinal) == true;
        if ((requestsOpenVpn || c.OpenVpnRegistrationSha256 is not null) &&
            (!OpenVpnOnly(c) || c.OpenVpnRegistrationSha256 is not { } openVpnDigest ||
             !ManagedNativeContract.Hash(openVpnDigest) || c.WindowsIpsecRegistrationSha256 is not null))
            throw new InvalidDataException("OpenVPN exige un fournisseur candidat dédié et une inscription protégée.");
        if (c.WindowsIpsecRegistrationSha256 is not null &&
            (!ManagedNativeContract.Hash(c.WindowsIpsecRegistrationSha256) ||
             !WindowsIpsecRegistration.PrivateIpv4(c.PhysicalAddress) ||
             c.EnabledProtocols is not (["l2tp_ipsec"] or ["ikev2"])))
            throw new InvalidDataException("Le fournisseur IPsec Windows exige une interface privée et un protocole dédié.");
        if (c.Schema != Schema || c.Mode != ManagedNativeContract.Mode || c.ServerMachineId == Guid.Empty || !ManagedNativeContract.Id(c.Organization) || !ManagedNativeContract.Id(c.Hub) || Uri.CheckHostName(c.ServerName) != UriHostNameType.Dns || c.ControlPort == 0 || c.ServerCertificateThumbprint is not { Length: 40 } || !c.ServerCertificateThumbprint.All(Uri.IsHexDigit) || c.PipeName is not { Length: > 0 and <= 128 } || c.PipeName.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_')) || string.IsNullOrWhiteSpace(c.BorrowedNatName) || c.ExistingReservations is not { Length: > 0 and <= 128 }) throw new InvalidDataException("Configuration Host native invalide.");
        _ = ManagedNativeContract.Address(c.PhysicalAddress);
        if (!Path.IsPathFullyQualified(c.StateRoot)) throw new InvalidDataException("Chemin de données absolu requis.");
        if (AllowsProtocol(c, "wireguard") || HasWireGuardSettings(c))
        {
            bool validTool = c.WireGuardToolPath == "" ? c.WireGuardToolSha256 == "" :
                !string.IsNullOrEmpty(c.WireGuardToolPath) && Path.IsPathFullyQualified(c.WireGuardToolPath) &&
                ManagedNativeContract.Hash(c.WireGuardToolSha256);
            if (c.WireGuardListenPort == 0 || string.IsNullOrEmpty(c.WireGuardLibraryPath) ||
                !Path.IsPathFullyQualified(c.WireGuardLibraryPath) || !ManagedNativeContract.Hash(c.WireGuardLibrarySha256) || !validTool)
                throw new InvalidDataException("Configuration WireGuard incomplète ou invalide.");
        }
        var nat = NetworkGrantVerifier.Prefix(c.BorrowedNatPrefix);
        foreach (var pool in ConfiguredPools(c))
        {
            if (string.IsNullOrEmpty(pool.Prefix) || string.IsNullOrEmpty(pool.Gateway) ||
                string.IsNullOrEmpty(pool.First) || string.IsNullOrEmpty(pool.Last))
                throw new InvalidDataException("Bloc d'adresses natif incomplet.");
            var prefix = NetworkGrantVerifier.Prefix(pool.Prefix);
            if (!nat.Contains(prefix.BaseAddress) || nat.PrefixLength > prefix.PrefixLength)
                throw new InvalidDataException("Sous-bloc hors NAT emprunté.");
            ValidateRange(pool.Prefix, pool.Gateway, pool.First, pool.Last);
        }
        _ = Plan(c);
    }
    private static void ValidateRange(string prefix, string gateway, string first, string last)
    {
        var pool = Ipv4Prefix.Parse(prefix); var a = Ipv4Prefix.Parse(first + "/32"); var b = Ipv4Prefix.Parse(last + "/32"); var g = Ipv4Prefix.Parse(gateway + "/32");
        if (!pool.Contains(a.Network) || !pool.Contains(b.Network) || !pool.Contains(g.Network) || a.Network > b.Network || g.Network >= a.Network && g.Network <= b.Network || a.Network == pool.Network || b.Network == (pool.Network | ~pool.Mask)) throw new InvalidDataException("Plage native/gateway incohérente.");
    }
    internal static void CheckMachine(NativeGatewayRuntimeConfig config)
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess || !WindowsIdentity.GetCurrent().IsSystem) throw new UnauthorizedAccessException("Host réservé à SYSTEM Windows x64.");
        using var search = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        using var rows = search.Get();
        var ids = new List<Guid>(); foreach (ManagementObject row in rows) using (row) { if (!Guid.TryParse(row["UUID"] as string, out var id)) throw new InvalidDataException("SMBIOS indisponible."); ids.Add(id); }
        if (ids.Count != 1 || ids[0] != config.ServerMachineId) throw new UnauthorizedAccessException("UUID matériel serveur différent.");
        HostStateSecurity.PrivatePath(config.StateRoot, true);
        if (AllowsProtocol(config, "wireguard"))
        {
            VerifyFile(config.WireGuardLibraryPath, config.WireGuardLibrarySha256);
            if (config.WireGuardToolPath.Length != 0)
                VerifyFile(config.WireGuardToolPath, config.WireGuardToolSha256);
        }
    }
    private static void VerifyFile(string path, string digest)
    {
        HostStateSecurity.PrivatePath(path, false);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), Convert.FromHexString(digest))) throw new CryptographicException("Empreinte de composant natif refusée.");
    }
}


