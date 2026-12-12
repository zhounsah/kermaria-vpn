using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.Rras;

/// <summary>A level-4 reported session, independent of Kermaria policy and of any grant.</summary>
public sealed record ReportedSstpProjection(Guid SessionId, RrasReportedIdentity Identity,
    IPAddress ClientIp, IPAddress ServerIp, uint InterfaceIndex,
    DateTimeOffset StartedAt, uint ClientEapType, uint? ClientInnerEapType)
{
    public override string ToString() => "ReportedSstpProjection";
}

public sealed record SstpProjectionSnapshot(SessionReadStatus Status,
    IReadOnlyList<ReportedSstpProjection> Sessions, uint? ErrorCode);

/// <summary>
/// Explicit read-only compatibility probe. MS-RRASM specifies level 4 for
/// enumeration, while the Win32 MprAdminConnectionEnum page lists levels 0–3.
/// Unsupported wrappers remain unavailable. This is not a provider gate.
/// </summary>
public sealed class WindowsRrasSstpProjectionReader
{
    private const uint PreferredBytes = 4 * 1024 * 1024;
    private static SstpProjectionSnapshot Unavailable(uint? error = null) =>
        new(SessionReadStatus.Unavailable, [], error);

    public SstpProjectionSnapshot Read()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 2) ||
            new WindowsRrasInventory().Read().Service != ServiceObservation.Running)
            return Unavailable();
        return ReadWindows();
    }

    [SupportedOSPlatform("windows6.2")]
    private static unsafe SstpProjectionSnapshot ReadWindows()
    {
        nint server = 0;
        byte* buffer = null;
        try
        {
            uint error = PInvoke.MprAdminServerConnect(default(PWSTR), &server);
            if (error != 0 || server == 0) return Unavailable(error == 0 ? null : error);
            uint count = 0, total = 0, resume = 0;
            error = PInvoke.MprAdminConnectionEnum(server, 4, &buffer, PreferredBytes, &count, &total, &resume);
            if (error != 0) return Unavailable(error);
            if (!ProjectionDecoder.ValidPage(error, count, total, buffer != null)) return Unavailable();
            var sessions = new List<ReportedSstpProjection>();
            var ids = new HashSet<Guid>();
            var handles = new HashSet<nint>();
            for (int i = 0; i < count; i++)
            {
                ref var native = ref ((RAS_CONNECTION_4*)buffer)[i];
                nint handle = native.hConnection;
                if (native.guid == Guid.Empty || handle == 0 || handle == -1 ||
                    !ids.Add(native.guid) || !handles.Add(handle))
                    return Unavailable();
                if (native.dwDeviceType != SstpProjectionDecoder.SstpDevice) continue;
                if (SstpProjectionDecoder.Decode(native, DateTimeOffset.UtcNow) is { } observation)
                    sessions.Add(observation);
            }
            return new(SessionReadStatus.Available, sessions.AsReadOnly(), null);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or
                                   OverflowException or MarshalDirectiveException)
        {
            return Unavailable();
        }
        finally
        {
            if (buffer != null) PInvoke.MprAdminBufferFree(buffer);
            if (server != 0) PInvoke.MprAdminServerDisconnect(server);
        }
    }
}

internal static class SstpProjectionDecoder
{
    // MS-RRASM RASDEVICETYPE and PPP LCP protocol id, verified against the SDK.
    internal const uint SstpDevice = 14;
    internal const uint PppEap = 0xC227;

    internal static ReportedSstpProjection? Decode(RAS_CONNECTION_4 row, DateTimeOffset now)
    {
        const uint ppp = 0x02;
        const uint documentedFlags = 0x01 | ppp | 0x08 | 0x10 | 0x20;
        if (row.dwDeviceType != SstpDevice || row.guid == Guid.Empty || row.hConnection == 0 ||
            row.hConnection == -1 || row.hInterface == 0 || row.hInterface == -1 || (uint)row.rasQuarState != 0 ||
            ((uint)row.dwConnectionFlags & ~documentedFlags) != 0 ||
            ((uint)row.dwConnectionFlags & (0x01 | ppp | 0x10)) != ppp ||
            row.ProjectionInfo.projectionInfoType != PInvoke.MPRAPI_PPP_PROJECTION_INFO_TYPE)
            return null;
        var projection = row.ProjectionInfo.Anonymous.PppProjectionInfo;
        if (projection.dwLcpError != 0 || projection.dwLcpTerminateReason != 0 ||
            projection.dwIPv4NegotiationError != 0 || projection.IPv4SubInterfaceIndex is 0 or > uint.MaxValue ||
            (uint)projection.dwAuthenticationProtocol != PppEap || projection.dwEapTypeId is 0 or > 255)
            return null;
        var user = ProjectionDecoder.TextOrNull(row.wszUserName.AsSpan());
        var domain = ProjectionDecoder.TextOrNull(row.wszLogonDomain.AsSpan());
        if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(domain))
            return null;
        var client = Address(projection.wszAddress.AsSpan());
        var server = Address(projection.wszRemoteAddress.AsSpan());
        if (client is null || server is null || client.Equals(server))
            return null;
        var startTicks = (long)(((ulong)(uint)row.connectionStartTime.dwHighDateTime << 32) | (uint)row.connectionStartTime.dwLowDateTime);
        DateTimeOffset started;
        try { started = DateTimeOffset.FromFileTime(startTicks).ToUniversalTime(); }
        catch (ArgumentOutOfRangeException) { return null; }
        if (startTicks == 0 || started > now)
            return null;
        if (projection.dwEapTypeId == 25 && projection.dwEmbeddedEAPTypeId is 0 or > 255)
            return null;
        uint? inner = projection.dwEapTypeId == 25 ? projection.dwEmbeddedEAPTypeId : null;
        return new(row.guid, new(user, domain), client, server, (uint)projection.IPv4SubInterfaceIndex, started, projection.dwEapTypeId, inner);
    }

    private static IPAddress? Address(ReadOnlySpan<char> field)
    {
        int length = field.IndexOf('\0');
        if (length <= 0 || !IPAddress.TryParse(field[..length], out var value) ||
            value.AddressFamily != AddressFamily.InterNetwork || !field[..length].SequenceEqual(value.ToString()) ||
            value.GetAddressBytes()[0] is 0 or 127 or >= 224)
            return null;
        return value;
    }
}
