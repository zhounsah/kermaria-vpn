using System.ComponentModel;
using System.Net;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;

namespace Kermaria.NativeGateway.Transport;

public sealed record L2tpIpsecEvidence(ulong SaContextId, ulong IkeSaId, string LocalIp, string RemoteIp,
    ushort LocalPort, ushort RemotePort, uint Cipher, string LocalCertificateSha256, string PeerCertificateSha256);
public sealed record L2tpIpsecSnapshot(IReadOnlyList<ulong> AllContextIds, IReadOnlyList<L2tpIpsecEvidence> ProvenPairs, DateTimeOffset ObservedAt);
public interface IL2tpIpsecEvidenceSource { L2tpIpsecSnapshot Read(); }
public sealed record RrasL2tpNativePortPolicy(string DeviceType, string MediaName, string DeviceName);

/// <summary>Read-only BFE/IPsec/IKEEXT enumeration. No filters or policies are added/changed.</summary>
public sealed class WindowsL2tpIpsecEvidenceSource : IL2tpIpsecEvidenceSource
{
    public L2tpIpsecSnapshot Read() => OperatingSystem.IsWindowsVersionAtLeast(6, 1) && Environment.Is64BitProcess
        ? ReadWindows() : throw new PlatformNotSupportedException("Preuve IPsec Windows x64 requise.");

    [SupportedOSPlatform("windows6.1")]
    private static unsafe L2tpIpsecSnapshot ReadWindows()
    {
        FWPM_ENGINE_HANDLE engine = default;
        Check(PInvoke.FwpmEngineOpen0(default(PCWSTR), 10, null, null, &engine), "Ouverture BFE en lecture");
        try
        {
            var ike = ReadIke(engine);
            IPSEC_SA_CONTEXT_ENUM_HANDLE enumeration = default;
            Check(PInvoke.IPsecSaContextCreateEnumHandle0(engine, null, &enumeration), "Énumérateur IPsec");
            try
            {
                var ids = new HashSet<ulong>(); var pairs = new List<L2tpIpsecEvidence>();
                for (int page = 0; page < 17; page++)
                {
                    IPSEC_SA_CONTEXT1** entries = null;
                    try
                    {
                        uint count = 0;
                        Check(PInvoke.IPsecSaContextEnum1(engine, enumeration, 256, &entries, &count), "Lecture IPsec");
                        if (count > 256 || count != 0 && entries == null) throw new InvalidDataException("Page IPsec invalide.");
                        for (int i = 0; i < count; i++)
                        {
                            if (entries[i] == null || entries[i]->saContextId == 0 || !ids.Add(entries[i]->saContextId) || ids.Count > 4096)
                                throw new InvalidDataException("Identité IPsec ambiguë.");
                            var c = *entries[i];
                            if (c.inboundSa == null || c.outboundSa == null) continue;
                            var inbound = DecodeSide(*c.inboundSa, FWP_DIRECTION.FWP_DIRECTION_INBOUND);
                            var outbound = DecodeSide(*c.outboundSa, FWP_DIRECTION.FWP_DIRECTION_OUTBOUND);
                            if (inbound is null || outbound is null || inbound != outbound || !ike.TryGetValue(inbound.MmId, out var mm) ||
                                mm.Local != inbound.Local || mm.Remote != inbound.Remote) continue;
                            pairs.Add(new(c.saContextId, inbound.MmId, inbound.Local, inbound.Remote, 1701, 1701,
                                inbound.Cipher, mm.LocalCert, mm.PeerCert));
                        }
                        if (count < 256) return new(ids.ToArray(), pairs.AsReadOnly(), DateTimeOffset.UtcNow);
                    }
                    finally { if (entries != null) PInvoke.FwpmFreeMemory0((void**)&entries); }
                }
                throw new InvalidDataException("Énumération IPsec excessive.");
            }
            finally { PInvoke.IPsecSaContextDestroyEnumHandle0(engine, enumeration); }
        }
        finally { PInvoke.FwpmEngineClose0(engine); }
    }

    [SupportedOSPlatform("windows6.1")]
    private static unsafe Dictionary<ulong, MainMode> ReadIke(FWPM_ENGINE_HANDLE engine)
    {
        IKEEXT_SA_ENUM_HANDLE enumeration = default;
        Check(PInvoke.IkeextSaCreateEnumHandle0(engine, null, &enumeration), "Énumérateur IKEEXT");
        try
        {
            var result = new Dictionary<ulong, MainMode>(); var ids = new HashSet<ulong>();
            for (int page = 0; page < 17; page++)
            {
                IKEEXT_SA_DETAILS1** entries = null;
                try
                {
                    uint count = 0;
                    Check(PInvoke.IkeextSaEnum1(engine, enumeration, 256, &entries, &count), "Lecture IKEEXT");
                    if (count > 256 || count != 0 && entries == null) throw new InvalidDataException("Page IKEEXT invalide.");
                    for (int i = 0; i < count; i++)
                    {
                        if (entries[i] == null || entries[i]->saId == 0 || !ids.Add(entries[i]->saId) || ids.Count > 4096) throw new InvalidDataException("SA IKEEXT ambiguë.");
                        var row = *entries[i];
                        if (row.ipVersion != FWP_IP_VERSION.FWP_IP_VERSION_V4 || row.keyModuleType != IKEEXT_KEY_MODULE_TYPE.IKEEXT_KEY_MODULE_IKE ||
                            row.ikeCredentials.numCredentials != 1 || row.ikeCredentials.credentials == null) continue;
                        var pair = row.ikeCredentials.credentials[0];
                        string? local = Certificate(pair.localCredentials), peer = Certificate(pair.peerCredentials);
                        if (local is null || peer is null) continue;
                        result.Add(row.saId, new(Address(row.ikeTraffic.localV4Address), Address(row.ikeTraffic.remoteV4Address), local, peer));
                    }
                    if (count < 256) return result;
                }
                finally { if (entries != null) PInvoke.FwpmFreeMemory0((void**)&entries); }
            }
            throw new InvalidDataException("Énumération IKEEXT excessive.");
        }
        finally { PInvoke.IkeextSaDestroyEnumHandle0(engine, enumeration); }
    }
    private static unsafe string? Certificate(IKEEXT_CREDENTIAL1 value)
    {
        if (value.authenticationMethodType != IKEEXT_AUTHENTICATION_METHOD_TYPE.IKEEXT_CERTIFICATE || value.certificate == null) return null;
        var cert = value.certificate->certificate;
        if (cert.size is < 1 or > 65536 || cert.data == null) return null;
        // Public DER only; never read credential/SA key blobs.
        return Convert.ToHexString(SHA256.HashData(new ReadOnlySpan<byte>(cert.data, checked((int)cert.size))));
    }
    private static unsafe Side? DecodeSide(IPSEC_SA_DETAILS1 row, FWP_DIRECTION direction)
    {
        var t = row.traffic;
        if (row.ipVersion != FWP_IP_VERSION.FWP_IP_VERSION_V4 || t.ipVersion != FWP_IP_VERSION.FWP_IP_VERSION_V4 ||
            row.saDirection != direction || t.trafficType != IPSEC_TRAFFIC_TYPE.IPSEC_TRAFFIC_TYPE_TRANSPORT ||
            row.saBundle.mmSaId == 0 || row.saBundle.numSAs != 1 || row.saBundle.saList == null ||
            Effective(row.transportFilter, PInvoke.FWPM_CONDITION_IP_PROTOCOL, t.ipProtocol) != 17 ||
            Effective(row.transportFilter, PInvoke.FWPM_CONDITION_IP_LOCAL_PORT, t.localPort) != 1701 ||
            Effective(row.transportFilter, PInvoke.FWPM_CONDITION_IP_REMOTE_PORT, t.remotePort) != 1701) return null;
        var transform = row.saBundle.saList[0];
        if (transform.saTransformType != IPSEC_TRANSFORM_TYPE.IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER || transform.espAuthAndCipherInformation == null) return null;
        var cipher = transform.espAuthAndCipherInformation->saCipherInformation.cipherTransform.cipherTransformId.cipherType;
        if (cipher is not (IPSEC_CIPHER_TYPE.IPSEC_CIPHER_TYPE_AES_128 or IPSEC_CIPHER_TYPE.IPSEC_CIPHER_TYPE_AES_192 or IPSEC_CIPHER_TYPE.IPSEC_CIPHER_TYPE_AES_256)) return null;
        return new(row.saBundle.mmSaId, Address(t.localV4Address), Address(t.remoteV4Address), (uint)cipher);
    }
    private static unsafe uint? Effective(FWPM_FILTER0* filter, Guid key, uint actual)
    {
        if (actual != 0) return actual;
        if (filter == null || filter->numFilterConditions > 128 || filter->numFilterConditions != 0 && filter->filterCondition == null) return null;
        uint? found = null;
        for (int i = 0; i < filter->numFilterConditions; i++)
        {
            var c = filter->filterCondition[i];
            if (c.fieldKey != key) continue;
            if (found is not null || c.matchType != FWP_MATCH_TYPE.FWP_MATCH_EQUAL) return null;
            found = c.conditionValue.type switch
            {
                FWP_DATA_TYPE.FWP_UINT8 => c.conditionValue.uint8,
                FWP_DATA_TYPE.FWP_UINT16 => c.conditionValue.uint16,
                _ => null
            };
            if (found is null) return null;
        }
        return found;
    }
    private static string Address(uint hostOrder) => new IPAddress(new byte[] { (byte)(hostOrder >> 24), (byte)(hostOrder >> 16), (byte)(hostOrder >> 8), (byte)hostOrder }).ToString();
    private static void Check(uint error, string operation) { if (error != 0) throw new Win32Exception(unchecked((int)error), operation); }
    private sealed record MainMode(string Local, string Remote, string LocalCert, string PeerCert);
    private sealed record Side(ulong MmId, string Local, string Remote, uint Cipher);
}
