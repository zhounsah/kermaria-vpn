using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;

namespace Kermaria.NativeVpn.Ras;

internal static class RasWindowsEvidence
{
    internal static (uint Index, ulong Tx, ulong Rx)? FindInterface(IPAddress projected)
    {
        var matches = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up &&
            n.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel &&
            n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(projected))).ToArray();
        if (matches.Length != 1) return null;
        var nic = matches[0];
        var index = nic.GetIPProperties().GetIPv4Properties()?.Index ?? 0;
        int ipv6Index = nic.Supports(NetworkInterfaceComponent.IPv6) ? nic.GetIPProperties().GetIPv6Properties()?.Index ?? 0 : 0;
        if (index <= 0 || HasDefaultRoute((uint)index) ||
            (ipv6Index > 0 && ipv6Index != index && HasDefaultRoute((uint)ipv6Index))) return null;
        var stats = nic.GetIPStatistics();
        if (stats.BytesSent < 0 || stats.BytesReceived < 0) return null;
        return ((uint)index, (ulong)stats.BytesSent, (ulong)stats.BytesReceived);
    }

    private static unsafe bool HasDefaultRoute(uint index)
    {
        MIB_IPFORWARD_TABLE2* table = null;
        uint error = (uint)PInvoke.GetIpForwardTable2(ADDRESS_FAMILY.AF_UNSPEC, &table);
        if (error != 0 || table == null) throw new InvalidOperationException($"Lecture des routes impossible ({error}).");
        try
        {
            if (table->NumEntries > 100000) throw new InvalidOperationException("Table de routes excessive.");
            var rows = new ReadOnlySpan<MIB_IPFORWARD_ROW2>(&table->Table.e0, checked((int)table->NumEntries));
            foreach (ref readonly var row in rows)
                if (row.InterfaceIndex == index && row.DestinationPrefix.PrefixLength == 0) return true;
            return false;
        }
        finally { PInvoke.FreeMibTable(table); }
    }

    // Une SA Quick Mode est recherchée dans les deux sens pour le trafic L2TP,
    // puis reliée à sa SA IKE par MmSaId pour vérifier les deux certificats.
    internal static bool HasL2tpIpsecSa(IPAddress local, IPAddress remote, string expectedThumbprint)
    {
        using var searcher = new ManagementObjectSearcher(@"root\StandardCimv2",
            "SELECT LocalEndpoint,RemoteEndpoint,LocalPort,RemotePort,IpProtocol,FirstCipherAlgorithm,SecondCipherAlgorithm,FirstIntegrityAlgorithm,SecondIntegrityAlgorithm,InboundDirection,MmSaId FROM MSFT_NetQuickModeSA")
        { Options = new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(5), ReturnImmediately = true } };
        using var results = searcher.Get();
        var inbound = new HashSet<ulong>();
        var outbound = new HashSet<ulong>();
        foreach (ManagementObject sa in results)
        {
            using (sa)
            {
                if (!IPAddress.TryParse(sa["LocalEndpoint"] as string, out var foundLocal) || !foundLocal.Equals(local) ||
                    !IPAddress.TryParse(sa["RemoteEndpoint"] as string, out var foundRemote) || !foundRemote.Equals(remote) ||
                    Convert.ToUInt32(sa["IpProtocol"]) != 17 || Convert.ToUInt32(sa["LocalPort"]) != 1701 ||
                    Convert.ToUInt32(sa["RemotePort"]) != 1701) continue;
                uint cipher1 = Convert.ToUInt32(sa["FirstCipherAlgorithm"]);
                uint cipher2 = Convert.ToUInt32(sa["SecondCipherAlgorithm"]);
                uint integrity1 = Convert.ToUInt32(sa["FirstIntegrityAlgorithm"]);
                uint integrity2 = Convert.ToUInt32(sa["SecondIntegrityAlgorithm"]);
                if (!(StrongTransform(cipher1, integrity1) || StrongTransform(cipher2, integrity2))) continue;
                if (sa["InboundDirection"] is not bool incoming || sa["MmSaId"] is null) continue;
                ulong id = Convert.ToUInt64(sa["MmSaId"]);
                if (id == 0) continue;
                if (incoming) inbound.Add(id); else outbound.Add(id);
            }
        }
        inbound.IntersectWith(outbound);
        foreach (ulong id in inbound)
            if (HasExpectedCertificates(id, expectedThumbprint)) return true;
        return false;
    }

    private static unsafe bool HasExpectedCertificates(ulong id, string expectedThumbprint)
    {
        // RPC_C_AUTHN_WINNT, contexte local uniquement.
        uint error = PInvoke.FwpmEngineOpen0(10, null, null, out var engine);
        if (error != 0) throw new InvalidOperationException($"Moteur WFP indisponible ({error}).");
        using (engine)
        {
            IKEEXT_SA_DETAILS0* details = null;
            error = PInvoke.IkeextSaGetById0(engine, id, out details);
            if (error != 0 || details == null) return false;
            try
            {
                var credentials = details->ikeCredentials;
                if (details->saId != id || credentials.numCredentials != 1 || credentials.credentials == null) return false;
                byte[] expected = Convert.FromHexString(expectedThumbprint);
                for (int i = 0; i < credentials.numCredentials; i++)
                {
                    var pair = credentials.credentials[i];
                    if (!CertificateMethod(pair.localCredentials.authenticationMethodType) ||
                        !CertificateMethod(pair.peerCredentials.authenticationMethodType) ||
                        pair.localCredentials.Anonymous.certificate == null || pair.peerCredentials.Anonymous.certificate == null) continue;
                    var hash = pair.peerCredentials.Anonymous.certificate->certHash;
                    if (hash.size == expected.Length && hash.data != null &&
                        CertificateHashMatches(new ReadOnlySpan<byte>(hash.data, (int)hash.size), expected)) return true;
                }
                return false;
            }
            finally
            {
                void* memory = details;
                PInvoke.FwpmFreeMemory0(&memory);
            }
        }
    }

    internal static bool CertificateHashMatches(ReadOnlySpan<byte> actual, ReadOnlySpan<byte> expected) =>
        actual.Length == 20 && expected.Length == 20 && CryptographicOperations.FixedTimeEquals(actual, expected);

    // MSFT_NetQuickModeSA : AES-256=65003 et SHA-256=65001.
    internal static bool StrongTransform(uint cipher, uint integrity) => cipher == 65003 && integrity == 65001;

    internal static bool CertificateMethod(IKEEXT_AUTHENTICATION_METHOD_TYPE method) => method is
        IKEEXT_AUTHENTICATION_METHOD_TYPE.IKEEXT_CERTIFICATE or
        IKEEXT_AUTHENTICATION_METHOD_TYPE.IKEEXT_CERTIFICATE_ECDSA_P256 or
        IKEEXT_AUTHENTICATION_METHOD_TYPE.IKEEXT_CERTIFICATE_ECDSA_P384;
}
