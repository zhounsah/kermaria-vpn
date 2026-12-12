using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.Sstp;

// Intentionally unmintable. Enabling native activation requires a reviewed authority implementation,
// not changing a boolean or accepting a caller's LAB_ONLY string. No factory exists in this assembly.
internal sealed class NativeDialCapability
{
    internal SstpInspectionRequest Request { get; }
    internal char[] EapUserName { get; }
    internal byte[] EapData { get; }
    private NativeDialCapability(SstpInspectionRequest request, char[] name, byte[] data)
    { Request = request; EapUserName = name; EapData = data; }
    public override string ToString() => "NativeDialCapability [masquée]";
}

// Compiled native boundary; Start is denied before allocating or calling RAS in the delivered build.
// No native capability producer, EAP identity acquisition, or session evidence provider is supplied.
internal sealed unsafe class NativeRasDialAdapter : IRasDialAdapter
{
    private RASDIALFUNC? notifier;
    private RASDIALPARAMSW* parameters;
    private RASDIALEXTENSIONS* extensions;
    private byte* eap;
    private int eapBytes;
    private bool started;

    public DialStart Start(DialAuthorityLease lease, Action<DialNotice> callback)
    {
        var capability = lease.NativeCapability;
        // This gate cannot be satisfied by fixtures, an inspection request, or reflection-free public code.
        if (capability is null || !lease.IsCurrent || !lease.OwnsExclusiveConnection ||
            !ReferenceEquals(capability.Request, lease.Request) || !WindowsSstpInspector.ValidRequest(capability.Request))
            return new(5, 0, DialOwnership.None);
        if (started) return new(5, 0, DialOwnership.None);
        started = true;
        var name = capability.EapUserName;
        var data = capability.EapData;
        // No empty-identity fallback. Only bounded, explicitly approved EAP material, never saved passwords.
        if (name.Length is < 1 or > 256 || name.Any(c => char.IsControl(c) || char.IsSurrogate(c)) ||
            data.Length is < 1 or > 65536) return new(5, 0, DialOwnership.None);
        parameters = (RASDIALPARAMSW*)NativeMemory.AllocZeroed((nuint)sizeof(RASDIALPARAMSW));
        extensions = (RASDIALEXTENSIONS*)NativeMemory.AllocZeroed((nuint)sizeof(RASDIALEXTENSIONS));
        eapBytes = data.Length;
        eap = (byte*)NativeMemory.AllocZeroed((nuint)eapBytes);
        data.AsSpan().CopyTo(new Span<byte>(eap, eapBytes));
        parameters->dwSize = (uint)sizeof(RASDIALPARAMSW);
        capability.Request.EntryName.AsSpan().CopyTo(parameters->szEntryName.AsSpan());
        name.AsSpan().CopyTo(parameters->szUserName.AsSpan());
        // PhoneNumber stays empty to consume ONLY the approved PBK endpoint. No override or implicit PBK.
        // Password/domain/callback stay zero; this is not sufficient to prove absence of ambient auth:
        // the unmintable authority gate stays closed until the EAP provider contract is qualified.
        extensions->dwSize = (uint)sizeof(RASDIALEXTENSIONS);
        extensions->RasEapInfo.dwSizeofEapInfo = (uint)eapBytes;
        extensions->RasEapInfo.pbEapInfo = eap;
        // PausedStates, custom scripting, auth skipping, parent UI and all optional flags remain zero.
        notifier = (_, state, error) =>
        {
            try { callback(new((uint)state, error)); }
            catch (Exception) { /* No managed exception may cross the native callback boundary. */ }
        };
        HRASCONN connection = default; // required NULL input, even on failures preserve returned handle
        uint result;
        fixed (char* path = capability.Request.PhonebookPath)
            result = PInvoke.RasDial(extensions, new PCWSTR(path), parameters, 0,
                (void*)Marshal.GetFunctionPointerForDelegate(notifier), &connection);
        // RasDial itself does not attest exclusivity. A future capability must supply that proof.
        return new(result, (nint)connection.Value, DialOwnership.ReferencedOrAmbiguous);
    }

    public DialStatus Status(nint handle)
    {
        var status = new RASCONNSTATUSW { dwSize = (uint)sizeof(RASCONNSTATUSW) };
        uint error = PInvoke.RasGetConnectStatus(new HRASCONN((void*)handle), &status);
        return new(error, (uint)status.rasconnstate, status.dwError);
    }

    public DialProjection Projection(nint handle)
        => ReadProjection(handle, ReadProjectionNative);

    // The test seam is internal; production calls only RasGetProjectionInfoEx with the cycle's handle.
    internal unsafe delegate uint ProjectionReader(nint handle, RAS_PROJECTION_INFO* projection, uint* bytes);

    private static uint ReadProjectionNative(nint handle, RAS_PROJECTION_INFO* projection, uint* bytes) =>
        PInvoke.RasGetProjectionInfoEx(new HRASCONN((void*)handle), projection, bytes);

    internal static DialProjection ReadProjection(nint handle, ProjectionReader read)
    {
        var projection = new RAS_PROJECTION_INFO { version = RASAPIVERSION.RASAPIVERSION_601 };
        uint bytes = (uint)sizeof(RAS_PROJECTION_INFO);
        uint error = read(handle, &projection, &bytes);
        if (error != 0) return new(error, false, 0, 0);
        return DecodeProjection(projection, bytes);
    }

    internal static DialProjection DecodeProjection(RAS_PROJECTION_INFO projection, uint bytes)
    {
        if (bytes != sizeof(RAS_PROJECTION_INFO) || projection.version != RASAPIVERSION.RASAPIVERSION_601 ||
            projection.type != RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_PPP)
            return new(13, false, 0, 0);
        var ppp = projection.Anonymous.ppp;
        var address = ppp.ipv4Address.S_un.S_un_b;
        uint client = ((uint)address.s_b1 << 24) | ((uint)address.s_b2 << 16) | ((uint)address.s_b3 << 8) | address.s_b4;
        var remote = ppp.ipv4ServerAddress.S_un.S_un_b;
        uint server = ((uint)remote.s_b1 << 24) | ((uint)remote.s_b2 << 16) | ((uint)remote.s_b3 << 8) | remote.s_b4;
        const RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL Eap = RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_EAP;
        const RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL Chap = RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_CHAP;
        if (ppp.dwServerAuthenticationProtocol == Eap && ppp.dwServerEapTypeId == 0)
            return new(13, false, 0, 0);
        return new(0, true, ppp.dwIPv4NegotiationError, ppp.dwIPv4NegotiationError == 0 ? client : 0)
        {
            // IPv4 addresses are valid only when IPCP succeeded. A zero server address means unavailable.
            ServerIpv4 = ppp.dwIPv4NegotiationError == 0 && server != 0 ? server : null,
            Ipv6Error = ppp.dwIPv6NegotiationError,
            CcpError = ppp.dwCcpError,
            ClientAuthenticationProtocol = (uint)ppp.dwAuthenticationProtocol,
            ClientAuthenticationData = ppp.dwAuthenticationProtocol == Chap ? (uint)ppp.dwAuthenticationData : null,
            ServerAuthenticationProtocol = (uint)ppp.dwServerAuthenticationProtocol,
            ServerAuthenticationData = ppp.dwServerAuthenticationProtocol == Chap ? (uint)ppp.dwServerAuthenticationData : null,
            EapTypeId = ppp.dwAuthenticationProtocol == Eap ? ppp.dwEapTypeId : 0,
            ServerEapTypeId = ppp.dwServerAuthenticationProtocol == Eap ? ppp.dwServerEapTypeId : null,
            Multilink = ppp.fBundled || ppp.fMultilink
        };
    }

    public uint HangUp(nint handle) => PInvoke.RasHangUp(new HRASCONN((void*)handle));

    public void ReleaseAfterTeardown()
    {
        // Called ONLY after ERROR_INVALID_HANDLE. On uncertainty the lifecycle roots this adapter.
        if (parameters != null)
        { CryptographicOperations.ZeroMemory(new Span<byte>(parameters, sizeof(RASDIALPARAMSW))); NativeMemory.Free(parameters); parameters = null; }
        if (extensions != null)
        { CryptographicOperations.ZeroMemory(new Span<byte>(extensions, sizeof(RASDIALEXTENSIONS))); NativeMemory.Free(extensions); extensions = null; }
        if (eap != null)
        { CryptographicOperations.ZeroMemory(new Span<byte>(eap, eapBytes)); NativeMemory.Free(eap); eap = null; }
        GC.KeepAlive(notifier);
        notifier = null;
    }
}
