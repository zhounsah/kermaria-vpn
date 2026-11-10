using System.Security.Principal;
using System.Text.Json;
using Kermaria.NativeGateway.Policy;

internal sealed record WfpGuestConfiguration(string Mode, string MachineName, string[] Pools, string[] Legacy, string Client, string[] Allowed, string ControlAddress, ushort ControlPort, ulong InterfaceLuid, string PrincipalCertificateSha256)
{
    internal static WfpGuestConfiguration Load(string path)
    {
        // Aucun chemin de lancement natif n'est exécuté par les tests ordinaires.
        if (!OperatingSystem.IsWindows() || Environment.MachineName != "KVP-WIN-GW" || !WindowsIdentity.GetCurrent().IsSystem)
            throw new UnauthorizedAccessException("Recette WFP réservée à SYSTEM sur KVP-WIN-GW, jamais RDC/production.");
        var config = JsonSerializer.Deserialize<WfpGuestConfiguration>(File.ReadAllText(path)) ?? throw new ArgumentException("Configuration absente.");
        if (config.Mode != "LAB_ONLY" || config.MachineName != Environment.MachineName) throw new UnauthorizedAccessException("Identité LAB refusée.");
        _ = new NativePolicyPlan(config.Pools.Select(Ipv4Prefix.Parse), config.Legacy.Select(Ipv4Prefix.Parse));
        _ = new NativePeerBinding(Ipv4Prefix.Parse(config.Client), config.InterfaceLuid, config.PrincipalCertificateSha256);
        return config;
    }
}

/// <summary>Fixture explicite de laboratoire, ne vérifie pas une identité mTLS de production.</summary>
internal sealed class WfpGuestFixtureAuthorization(NativePeerBinding expected) : IServerPeerAuthorization
{
    public void Check()
    {
        if (Environment.MachineName != "KVP-WIN-GW" || !WindowsIdentity.GetCurrent().IsSystem)
            throw new UnauthorizedAccessException("Hors invité LAB.");
    }
    public void CheckBinding(Ipv4Prefix client, ulong interfaceLuid, string principalCertificateSha256)
    {
        Check();
        if (client != expected.Client || interfaceLuid != expected.InterfaceLuid || principalCertificateSha256 != expected.PrincipalCertificateSha256)
            throw new UnauthorizedAccessException("Tuple LAB différent.");
    }
}
