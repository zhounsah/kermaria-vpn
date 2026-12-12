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
public sealed record L2tpStrongSwanTransport(string LocalIp, string RemoteIp, uint InboundSpi, uint OutboundSpi);
public sealed record L2tpWfpTransportBinding(ulong SaContextId, L2tpStrongSwanTransport Transport, uint Cipher, DateTimeOffset ObservedAt);
public enum L2tpWfpCorrelationStatus { Matched, NoMatchingContext, MultipleMatchingContexts, IncompleteContext, TransportMismatch }
public sealed record L2tpWfpCorrelation(L2tpWfpCorrelationStatus Status, L2tpWfpTransportBinding? Binding);

// Read-only diagnostics: these fields describe enumerated SA contexts, not the
// security association used by any particular datagram or outgoing packet.
public sealed record L2tpKernelSideObservation(string EndpointScope, uint? Spi, uint? Cipher,
    bool ExactL2tpSelectors, ushort? LocalUdpEncapsulationPortRaw, ushort? RemoteUdpEncapsulationPortRaw);
public sealed record L2tpKernelContextObservation(ulong SaContextId, L2tpKernelSideObservation? Inbound,
    L2tpKernelSideObservation? Outbound);
public sealed record L2tpKernelObservation(DateTimeOffset ObservedAt, bool PacketAssociationAvailable,
    IReadOnlyList<L2tpKernelContextObservation> Contexts);

/// <summary>Read-only BFE/IPsec/IKEEXT enumeration. No filters or policies are added/changed.</summary>
public sealed class WindowsL2tpIpsecEvidenceSource : IL2tpIpsecEvidenceSource
{
    public L2tpIpsecSnapshot Read() => OperatingSystem.IsWindowsVersionAtLeast(6, 1) && Environment.Is64BitProcess
        ? ReadWindows() : throw new PlatformNotSupportedException("Preuve IPsec Windows x64 requise.");

    /// <summary>Correlate the authenticated and already scoped strongSwan CHILD_SA with its Windows kernel transport.</summary>
    /// <remarks>The expected tuple and SPIs must come from the protected VICI lease, never from received UDP.</remarks>
    public L2tpWfpTransportBinding? ReadStrongSwanTransport(L2tpStrongSwanTransport expected) =>
        AssessStrongSwanTransport(expected).Binding;

    /// <summary>Report why a lease-scoped SA inventory correlation was accepted or refused.</summary>
    /// <remarks>A match is not evidence that a specific datagram used this SA.</remarks>
    public L2tpWfpCorrelation AssessStrongSwanTransport(L2tpStrongSwanTransport expected)
    {
        ArgumentNullException.ThrowIfNull(expected);
        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 1) || !Environment.Is64BitProcess)
            throw new PlatformNotSupportedException("Preuve IPsec Windows x64 requise.");
        if (!CanonicalIpv4(expected.LocalIp) || !CanonicalIpv4(expected.RemoteIp) || expected.LocalIp == expected.RemoteIp ||
            expected.InboundSpi == 0 || expected.OutboundSpi == 0)
            throw new ArgumentException("Invalid expected IPsec transport.", nameof(expected));
        return ReadStrongSwanWindows(expected);
    }

    /// <summary>Enumerate matching Windows transport contexts without exposing keys or packet contents.</summary>
    /// <remarks>SPI and NAT-T ports describe installed SAs; they do not bind any UDP datagram to a lease.</remarks>
    public L2tpKernelObservation ObserveStrongSwanContexts(string localIp, string remoteIp)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 1) || !Environment.Is64BitProcess)
            throw new PlatformNotSupportedException("Windows x64 IPsec observation required.");
        if (!CanonicalIpv4(localIp) || !CanonicalIpv4(remoteIp) || localIp == remoteIp)
            throw new ArgumentException("Distinct canonical IPv4 endpoints are required.");
        return ObserveStrongSwanContextsWindows(localIp, remoteIp);
    }

    [SupportedOSPlatform("windows6.1")]
    private static unsafe L2tpKernelObservation ObserveStrongSwanContextsWindows(string localIp, string remoteIp)
    {
        FWPM_ENGINE_HANDLE engine = default;
        Check(PInvoke.FwpmEngineOpen0(default(PCWSTR), 10, null, null, &engine), "Read IPsec diagnostic contexts");
        try { return ProjectDiagnosticContexts(ReadTransportContexts(engine).Contexts, localIp, remoteIp, DateTimeOffset.UtcNow); }
        finally { PInvoke.FwpmEngineClose0(engine); }
    }

    internal static L2tpKernelObservation ProjectDiagnosticContexts(IEnumerable<TransportContext> contexts,
        string localIp, string remoteIp, DateTimeOffset observedAt)
    {
        var expected = new L2tpStrongSwanTransport(localIp, remoteIp, 0, 0);
        var rows = contexts.Where(c => MatchesEndpoint(c.Inbound, expected) || MatchesEndpoint(c.Outbound, expected))
            .Select(c => new L2tpKernelContextObservation(c.Id, DiagnosticSide(c.Inbound, expected),
                DiagnosticSide(c.Outbound, expected))).ToArray();
        return new(observedAt, PacketAssociationAvailable: false, Array.AsReadOnly(rows));
    }

    private static L2tpKernelSideObservation? DiagnosticSide(Side? side, L2tpStrongSwanTransport expected)
    {
        if (side is null) return null;
        string scope = side.Local == expected.LocalIp && side.Remote == expected.RemoteIp ? "exact" :
            MatchesEndpoint(side, expected) ? "wildcard" : "other";
        return new(scope, side.Spi == 0 ? null : side.Spi, side.Cipher, side.ExactL2tp,
            side.LocalUdpEncapsulationPortRaw, side.RemoteUdpEncapsulationPortRaw);
    }

    private static bool CanonicalIpv4(string value) => IPAddress.TryParse(value, out var address) &&
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && address.ToString() == value;

    [SupportedOSPlatform("windows6.1")]
    private static unsafe L2tpIpsecSnapshot ReadWindows()
    {
        FWPM_ENGINE_HANDLE engine = default;
        Check(PInvoke.FwpmEngineOpen0(default(PCWSTR), 10, null, null, &engine), "Ouverture BFE en lecture");
        try
        {
            var ike = ReadIke(engine);
            var snapshot = ReadTransportContexts(engine);
            var pairs = new List<L2tpIpsecEvidence>();
            foreach (var c in snapshot.Contexts)
            {
                if (c.Inbound is not { Cipher: uint cipher, ExactL2tp: true } inbound || c.Outbound is not { ExactL2tp: true } outbound ||
                    !SameTransport(inbound, outbound) || inbound.MmId == 0 || inbound.MmId != outbound.MmId ||
                    !ike.TryGetValue(inbound.MmId, out var mm) || mm.Local != inbound.Local || mm.Remote != inbound.Remote)
                    continue;
                pairs.Add(new(c.Id, inbound.MmId, inbound.Local, inbound.Remote, 1701, 1701, cipher, mm.LocalCert, mm.PeerCert));
            }
            return new(snapshot.Ids, pairs.AsReadOnly(), DateTimeOffset.UtcNow);
        }
        finally { PInvoke.FwpmEngineClose0(engine); }
    }

    [SupportedOSPlatform("windows6.1")]
    private static unsafe L2tpWfpCorrelation ReadStrongSwanWindows(L2tpStrongSwanTransport expected)
    {
        FWPM_ENGINE_HANDLE engine = default;
        Check(PInvoke.FwpmEngineOpen0(default(PCWSTR), 10, null, null, &engine), "Read StrongSwan IPsec transport");
        try
        {
            return AssessStrongSwanContexts(ReadTransportContexts(engine).Contexts, expected, DateTimeOffset.UtcNow);
        }
        finally { PInvoke.FwpmEngineClose0(engine); }
    }

    // The existing one-lease ingress deliberately refuses even distinct SPIs
    // when multiple kernel contexts overlap its endpoint tuple.
    internal static L2tpWfpTransportBinding? MatchStrongSwanTransport(IEnumerable<TransportContext> rows,
        L2tpStrongSwanTransport expected, DateTimeOffset observedAt) =>
        AssessStrongSwanContexts(rows, expected, observedAt).Binding;

    internal static L2tpWfpCorrelation AssessStrongSwanContexts(IEnumerable<TransportContext> rows,
        L2tpStrongSwanTransport expected, DateTimeOffset observedAt)
    {
        var matchingTuple = rows.Where(c => MatchesEndpoint(c.Inbound, expected) || MatchesEndpoint(c.Outbound, expected)).ToArray();
        if (matchingTuple.Length == 0) return new(L2tpWfpCorrelationStatus.NoMatchingContext, null);
        if (matchingTuple.Length != 1) return new(L2tpWfpCorrelationStatus.MultipleMatchingContexts, null);
        var match = matchingTuple[0];
        if (match.Inbound is not { Cipher: uint cipher, ExactL2tp: true } inbound || match.Outbound is not { ExactL2tp: true } outbound)
            return new(L2tpWfpCorrelationStatus.IncompleteContext, null);
        if (inbound.Local != expected.LocalIp || inbound.Remote != expected.RemoteIp ||
            !SameTransport(inbound, outbound) || inbound.Spi != expected.InboundSpi || outbound.Spi != expected.OutboundSpi)
            return new(L2tpWfpCorrelationStatus.TransportMismatch, null);
        return new(L2tpWfpCorrelationStatus.Matched, new(match.Id, expected, cipher, observedAt));
    }

    [SupportedOSPlatform("windows6.1")]
    private static unsafe TransportSnapshot ReadTransportContexts(FWPM_ENGINE_HANDLE engine)
    {
        IPSEC_SA_CONTEXT_ENUM_HANDLE enumeration = default;
        Check(PInvoke.IPsecSaContextCreateEnumHandle0(engine, null, &enumeration), "Énumérateur IPsec");
        try
        {
            var ids = new HashSet<ulong>(); var contexts = new List<TransportContext>();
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
                        var inbound = c.inboundSa == null ? null : DecodeSide(*c.inboundSa, FWP_DIRECTION.FWP_DIRECTION_INBOUND);
                        var outbound = c.outboundSa == null ? null : DecodeSide(*c.outboundSa, FWP_DIRECTION.FWP_DIRECTION_OUTBOUND);
                        if (inbound is not null || outbound is not null) contexts.Add(new(c.saContextId, inbound, outbound));
                    }
                    if (count < 256) return new(ids.ToArray(), contexts.AsReadOnly());
                }
                finally { if (entries != null) PInvoke.FwpmFreeMemory0((void**)&entries); }
            }
            throw new InvalidDataException("Énumération IPsec excessive.");
        }
        finally { PInvoke.IPsecSaContextDestroyEnumHandle0(engine, enumeration); }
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
            row.saDirection != direction || t.trafficType != IPSEC_TRAFFIC_TYPE.IPSEC_TRAFFIC_TYPE_TRANSPORT)
            return null;
        var protocol = Effective(row.transportFilter, PInvoke.FWPM_CONDITION_IP_PROTOCOL, t.ipProtocol);
        var localPort = Effective(row.transportFilter, PInvoke.FWPM_CONDITION_IP_LOCAL_PORT, t.localPort);
        var remotePort = Effective(row.transportFilter, PInvoke.FWPM_CONDITION_IP_REMOTE_PORT, t.remotePort);
        if (protocol is not null and not 17 || localPort is not null and not 1701 || remotePort is not null and not 1701)
            return null;
        // An unconstrained transport for the same addresses is relevant to
        // ambiguity, but cannot provide an exact L2TP binding.
        bool exactL2tp = protocol == 17 && localPort == 1701 && remotePort == 1701;
        uint spi = 0;
        uint? cipher = null;
        if (row.saBundle.numSAs == 1 && row.saBundle.saList != null)
        {
            var transform = row.saBundle.saList[0];
            spi = transform.spi;
            if (transform.saTransformType == IPSEC_TRANSFORM_TYPE.IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER && transform.espAuthAndCipherInformation != null)
            {
                var value = transform.espAuthAndCipherInformation->saCipherInformation.cipherTransform.cipherTransformId.cipherType;
                if (value is IPSEC_CIPHER_TYPE.IPSEC_CIPHER_TYPE_AES_128 or IPSEC_CIPHER_TYPE.IPSEC_CIPHER_TYPE_AES_192 or IPSEC_CIPHER_TYPE.IPSEC_CIPHER_TYPE_AES_256)
                    cipher = (uint)value;
            }
        }
        var encapsulation = row.Anonymous.udpEncapsulation;
        return new(row.saBundle.mmSaId, Address(t.localV4Address), Address(t.remoteV4Address), cipher, spi, exactL2tp,
            encapsulation == null ? null : encapsulation->localUdpEncapPort,
            encapsulation == null ? null : encapsulation->remoteUdpEncapPort);
    }

    private static bool MatchesEndpoint(Side? side, L2tpStrongSwanTransport expected) =>
        side is not null && (side.Local == expected.LocalIp || side.Local == "0.0.0.0") &&
        (side.Remote == expected.RemoteIp || side.Remote == "0.0.0.0");
    private static bool SameTransport(Side inbound, Side outbound) =>
        inbound.Local == outbound.Local && inbound.Remote == outbound.Remote && inbound.Cipher == outbound.Cipher;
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
    internal sealed record Side(ulong MmId, string Local, string Remote, uint? Cipher, uint Spi, bool ExactL2tp,
        ushort? LocalUdpEncapsulationPortRaw = null, ushort? RemoteUdpEncapsulationPortRaw = null);
    internal sealed record TransportContext(ulong Id, Side? Inbound, Side? Outbound);
    private sealed record TransportSnapshot(ulong[] Ids, IReadOnlyList<TransportContext> Contexts);
}
