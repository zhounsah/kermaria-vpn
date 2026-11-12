using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.Ras;
using Kermaria.NativeVpn.WireGuard;

namespace Kermaria.Agent;

internal static class NativeClientSession
{
    internal static async Task RunAsync(NativeClientProfile profile, string sid, Action<bool> ready,
        CancellationToken stop, Action<string?>? transportStatus,
        Action<Kermaria.ServiceProtocol.VpnSessionObservation>? observe = null, string? stateDirectory = null)
    {
        using var authorization = new NativeClientLease(profile, sid, stateDirectory);
        INativeSession? session = null;
        NativeRasRouteSet? routes = null;
        try
        {
            if (profile.WireGuard is { } wg)
            {
                byte[] privateKey = Unprotect(wg.PrivateKeyFile, profile.Id);
                try
                {
                    session = await WindowsWireGuardManagedEngine.StartWithManagedNetworkAsync(new WireGuardManagedConfiguration
                    {
                        LibraryPath = wg.LibraryPath, LibrarySha256 = Convert.FromHexString(wg.LibrarySha256), PrivateKey = privateKey,
                        PeerPublicKey = Convert.FromBase64String(wg.PeerPublicKey), Endpoint = new IPEndPoint(IPAddress.Parse(profile.Endpoint), profile.EndpointPort),
                        LocalAddress = IPAddress.Parse(profile.LocalIp), LocalPrefixLength = 32,
                        AllowedIps = profile.AllowedPrefixes.Select(s => { var n = IPNetwork.Parse(s); return new WireGuardAllowedIp(n.BaseAddress, (byte)n.PrefixLength); }).ToArray(),
                        PersistentKeepaliveSeconds = wg.KeepaliveSeconds
                    }, authorization, stop);
                }
                finally { CryptographicOperations.ZeroMemory(privateKey); }
            }
            else
            {
                var resolved = await Dns.GetHostAddressesAsync(profile.ServerName, stop);
                if (resolved.Length != 1 || !resolved[0].Equals(IPAddress.Parse(profile.Endpoint)))
                    throw new UnauthorizedAccessException("Nom de passerelle natif hors endpoint de laboratoire autorisé");
                var ras = profile.Ras ?? throw new InvalidDataException("Configuration RAS absente");
                using var password = ras.PasswordFile is null ? null : ReadPassword(ras.PasswordFile, profile.Id);
                session = await WindowsRasEngine.StartAsync(new RasConfiguration
                {
                    PhonebookPath = ras.PhonebookPath, PhonebookSha256 = ras.PhonebookSha256, EntryName = ras.EntryName,
                    EntryId = ras.EntryId, CampaignId = ras.CampaignId, ServerName = profile.ServerName,
                    Protocol = profile.Protocol == "ikev2" ? RasVpnProtocol.Ikev2 : RasVpnProtocol.L2tp,
                    Authentication = profile.Protocol == "ikev2" ? RasAuthentication.MachineCertificate : RasAuthentication.LabMschapV2,
                    UserName = ras.UserName, Domain = ras.Domain, Password = password,
                    ExpectedPeerCertificateThumbprint = ras.ServerCertificateThumbprint,
                    TrustedSids = ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"]
                }, authorization, stop);
            }

            bool connected = false;
            long start = System.Diagnostics.Stopwatch.GetTimestamp();
            while (true)
            {
                stop.ThrowIfCancellationRequested(); authorization.Check();
                var observation = await session.ObserveAsync(stop);
                ActiveSessionEvidence.RequireNative(observation, profile.Protocol);
                if (observation.Protocol != profile.Protocol || observation.LocalAddress != profile.LocalIp || observation.InterfaceIndex == 0)
                    throw new InvalidDataException("Observation native non liée au profil");
                if (profile.Ras is not null && routes is null)
                    { routes = new NativeRasRouteSet(observation.InterfaceIndex, profile); routes.Apply(authorization); }
                if (!connected)
                {
                    // Generates a fresh encrypted exchange on this exact interface, including WireGuard's first handshake.
                    bool probe = await Probe(profile, observation.InterfaceIndex, stop);
                    observation = await session.ObserveAsync(stop);
                    ActiveSessionEvidence.RequireNative(observation, profile.Protocol, local: profile.LocalIp);
                    if (probe && observation.Negotiated)
                    {
                        authorization.Check();
                        observe?.Invoke(ActiveSessionEvidence.Capture(profile.Protocol,observation.Protocol,profile.Id,profile.Organization,
                            profile.Hub,observation.InterfaceIndex,profile.LocalIp,profile.AllowedPrefixes,"LAB_ONLY",observation,
                            authorization.Grant.ExpiresAt,authorization.Grant.Revision,authorization.Grant.MachineId,authorizedDns:[]));
                        connected = true; transportStatus?.Invoke(observation.Protocol); ready(true);
                    }
                    else if (System.Diagnostics.Stopwatch.GetElapsedTime(start) > TimeSpan.FromSeconds(90))
                        throw new TimeoutException("Trafic natif non établi dans le délai autorisé");
                }
                else if (!observation.Negotiated)
                    throw new IOException("Négociation native perdue");
                routes?.Check();
                if (connected) observe?.Invoke(ActiveSessionEvidence.Capture(profile.Protocol,observation.Protocol,profile.Id,profile.Organization,
                    profile.Hub,observation.InterfaceIndex,profile.LocalIp,profile.AllowedPrefixes,"LAB_ONLY",observation,
                    authorization.Grant.ExpiresAt,authorization.Grant.Revision,authorization.Grant.MachineId,authorizedDns:[]));
                await Task.Delay(TimeSpan.FromMilliseconds(250), stop);
            }
        }
        finally
        {
            ready(false); transportStatus?.Invoke(null);
            // RAS owns an ephemeral interface: close it before checking that its routes disappeared.
            // No compare-and-delete claim is made for externally recreated identical rows.
            try
            {
                if (session is not null) await session.DisposeAsync();
                routes?.ConfirmRemovedByInterfaceTeardown();
            }
            catch
            {
                string marker = Path.Combine(stateDirectory ?? L3ActiveProfiles.DirectoryPath, "native-" + profile.Id + ".quarantine");
                using var file = new FileStream(marker, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
                file.Write("native_cleanup_unconfirmed"u8); file.Flush(true);
                throw;
            }
        }
    }

    private static byte[] Unprotect(string path, string profileId)
    {
        byte[] encrypted = NativeClientProfiles.ReadProtected(path, 8192);
        try { return ProtectedData.Unprotect(encrypted, Encoding.UTF8.GetBytes("KermariaNative:" + profileId), DataProtectionScope.LocalMachine); }
        finally { CryptographicOperations.ZeroMemory(encrypted); }
    }
    private static SecureString ReadPassword(string path, string profileId)
    {
        byte[] clear = Unprotect(path, profileId);
        var result = new SecureString();
        try
        {
            if (clear.Length is < 2 or > 512 || clear.Length % 2 != 0) throw new InvalidDataException("Secret RAS invalide");
            foreach (char c in MemoryMarshal.Cast<byte, char>(clear.AsSpan())) result.AppendChar(c);
            result.MakeReadOnly(); return result;
        }
        catch { result.Dispose(); throw; }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetBestRoute(uint destination, uint source, out NativeIpv4Route route);
    private static async Task<bool> Probe(NativeClientProfile profile, uint index, CancellationToken stop)
    {
        uint destination = BitConverter.ToUInt32(IPAddress.Parse(profile.PeerIp).GetAddressBytes());
        uint error = GetBestRoute(destination, 0, out var route);
        // A newly activated adapter may still be completing Windows address/DAD setup.
        // Never send on a different route; absence is retried under the existing 90 s deadline.
        if (error != 0) return false;
        if (route.InterfaceIndex != index) throw new InvalidDataException($"Sonde native dirigée vers une autre interface ({route.InterfaceIndex}, attendu {index})");
        using var ping = new Ping(); byte[] challenge = RandomNumberGenerator.GetBytes(32);
        try
        {
            var reply = await ping.SendPingAsync(IPAddress.Parse(profile.PeerIp), TimeSpan.FromSeconds(1), challenge,
                new PingOptions(64, true), stop);
            return reply.Status == IPStatus.Success && reply.Address.Equals(IPAddress.Parse(profile.PeerIp)) &&
                reply.Buffer.AsSpan().SequenceEqual(challenge);
        }
        catch (PingException) { return false; }
    }
}

internal sealed class NativeRasRouteSet(uint index, NativeClientProfile profile)
{
    private readonly WindowsRouteApi api = new();
    private readonly List<NativeIpv4Route> rows = [];
    internal void Apply(INativeAuthorization authorization)
    {
        foreach (string prefix in profile.AllowedPrefixes)
        {
            authorization.Check(); var network = IPNetwork.Parse(prefix);
            uint mask = network.PrefixLength == 32 ? uint.MaxValue : uint.MaxValue << (32 - network.PrefixLength);
            mask = System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(mask);
            uint destination = BitConverter.ToUInt32(network.BaseAddress.GetAddressBytes());
            if (api.List().Any(r => r.Destination == destination && r.Mask == mask))
                throw new InvalidDataException("Route préexistante : activation native refusée");
            var row = new NativeIpv4Route { Destination = destination, Mask = mask, InterfaceIndex = index,
                NextHop = 0, Type = 3, Protocol = 3,
                Metric1 = 256, Metric2 = uint.MaxValue, Metric3 = uint.MaxValue, Metric4 = uint.MaxValue, Metric5 = uint.MaxValue };
            rows.Add(row); api.Create(row);
            // The legacy IPv4 API reports on-link PPP routes using the local
            // address as next hop. Capture the exact kernel-normalized row.
            var actual = api.List().Where(r => r.Destination == destination && r.Mask == mask && r.InterfaceIndex == index).ToArray();
            if (actual.Length != 1) throw new InvalidDataException("Création de route RAS non confirmée");
            uint localHop = BitConverter.ToUInt32(IPAddress.Parse(profile.LocalIp).GetAddressBytes());
            uint peerHop = BitConverter.ToUInt32(IPAddress.Parse(profile.PeerIp).GetAddressBytes());
            if (actual[0].NextHop != 0 && actual[0].NextHop != localHop && actual[0].NextHop != peerHop)
                throw new InvalidDataException("Normalisation de route RAS hors du tunnel autorisé");
            rows[^1] = actual[0];
        }
        Check();
    }
    internal void Check()
    {
        var interfaces = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up && n.Supports(NetworkInterfaceComponent.IPv4) &&
            n.GetIPProperties().GetIPv4Properties()?.Index == index &&
            n.GetIPProperties().UnicastAddresses.Any(a => a.Address.ToString() == profile.LocalIp)).ToArray();
        if (interfaces.Length != 1) throw new InvalidDataException("Interface RAS remplacée");
        var actual = api.List();
        foreach (var expected in rows)
            if (actual.Count(row => row.Destination == expected.Destination && row.Mask == expected.Mask &&
                row.InterfaceIndex == expected.InterfaceIndex && row.NextHop == expected.NextHop && row.Protocol == expected.Protocol) != 1)
                throw new InvalidDataException("Route native absente ou ambiguë");
    }
    internal void ConfirmRemovedByInterfaceTeardown()
    {
        if (api.List().Any(row => rows.Any(expected => row.InterfaceIndex == expected.InterfaceIndex &&
            row.Destination == expected.Destination && row.Mask == expected.Mask && row.NextHop == expected.NextHop)))
            throw new IOException("Retrait des routes RAS non confirmé ; aucune suppression aveugle effectuée");
    }
}
