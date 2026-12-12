using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.Sstp;

internal sealed class EntryConfiguration
{
    internal required Guid Id { get; init; }
    internal required uint Type { get; init; }
    internal required uint Strategy { get; init; }
    internal required uint Options { get; init; }
    internal required uint Options2 { get; init; }
    internal required uint Options3 { get; init; }
    internal required uint SubEntries { get; init; }
    internal required uint RedialCount { get; init; }
    internal required bool HasAlternates { get; init; }
    internal required string DeviceType { get; init; }
    internal required string Host { get; init; }
    internal required bool HasExternalHooks { get; init; }
    public override string ToString() => "EntryConfiguration [masquée]";
}

internal static class EntryPolicy
{
    internal static bool Matches(EntryConfiguration e, SstpInspectionRequest r) =>
        Matches(e, r.EntryId, r.ApprovedDevHost);

    internal static bool Matches(EntryConfiguration e, Guid entryId, string server) =>
        e.Id == entryId && e.Type == PInvoke.RASET_Vpn && e.Strategy == PInvoke.VS_SstpOnly &&
        e.DeviceType == PInvoke.RASDT_Vpn &&
        string.Equals(e.Host, server, StringComparison.OrdinalIgnoreCase) &&
        WindowsSstpInspector.ValidHost(e.Host) && !e.HasAlternates && !e.HasExternalHooks &&
        e.SubEntries <= 1 && e.RedialCount == 0 && e.Options3 == 0 &&
        (e.Options & (PInvoke.RASEO_RemoteDefaultGateway | PInvoke.RASEO_UseLogonCredentials |
            PInvoke.RASEO_Custom | PInvoke.RASEO_CustomScript | PInvoke.RASEO_RequirePAP |
            PInvoke.RASEO_RequireSPAP | PInvoke.RASEO_RequireCHAP | PInvoke.RASEO_RequireMsCHAP |
            PInvoke.RASEO_RequireMsCHAP2 | PInvoke.RASEO_RequireW95MSCHAP |
            PInvoke.RASEO_RequireEncryptedPw | PInvoke.RASEO_RequireMsEncryptedPw)) == 0 &&
        (e.Options & PInvoke.RASEO_RequireEAP) != 0 &&
        (e.Options2 & (PInvoke.RASEO2_ReconnectIfDropped | PInvoke.RASEO2_UsePreSharedKey |
            PInvoke.RASEO2_IPv6RemoteDefaultGateway)) == 0;
}

internal readonly record struct EntryRead(EntryConfiguration? Entry, uint? Error);

internal static class NativeEntryReader
{
    internal const uint MaximumEntryBytes = 64 * 1024;
    internal const uint BufferTooSmall = 603;

    internal static unsafe EntryRead Read(string path, string entry)
    {
        try
        {
            fixed (char* p = path)
            fixed (char* n = entry)
            {
                uint size = 0;
                uint error = PInvoke.RasGetEntryProperties(new PCWSTR(p), new PCWSTR(n), null, &size, null, null);
                if (error != 0 && error != BufferTooSmall) return new(null, error);
                if (!ValidSize(size)) return new(null, null);
                byte* buffer = (byte*)NativeMemory.AllocZeroed(size);
                try
                {
                    var value = (RASENTRYW*)buffer;
                    value->dwSize = (uint)sizeof(RASENTRYW);
                    uint returned = size;
                    error = PInvoke.RasGetEntryProperties(new PCWSTR(p), new PCWSTR(n), value, &returned, null, null);
                    if (error != 0) return new(null, error); // No unbounded retry on a changing source.
                    if (!ValidSize(returned) || returned > size || value->dwSize != sizeof(RASENTRYW)) return new(null, null);
                    return new(Decode(*value), null);
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(new Span<byte>(buffer, checked((int)size)));
                    NativeMemory.Free(buffer);
                }
            }
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or MarshalDirectiveException)
        { return new(null, null); }
    }

    internal static unsafe bool ValidSize(uint size) => size >= sizeof(RASENTRYW) && size <= MaximumEntryBytes;

    internal static EntryConfiguration? Decode(RASENTRYW e)
    {
        if (!Text(e.szDeviceType.AsSpan(), out string device) || !Text(e.szLocalPhoneNumber.AsSpan(), out string host) ||
            !Text(e.szScript.AsSpan(), out string script) || !Text(e.szCustomDialDll.AsSpan(), out string custom) ||
            !Text(e.szAutodialDll.AsSpan(), out string autodial) || !Text(e.szAutodialFunc.AsSpan(), out string function) ||
            !Text(e.szPrerequisitePbk.AsSpan(), out string prerequisitePbk) ||
            !Text(e.szPrerequisiteEntry.AsSpan(), out string prerequisiteEntry)) return null;
        return new()
        {
            Id = e.guidId, Type = e.dwType, Strategy = e.dwVpnStrategy,
            Options = e.dwfOptions, Options2 = e.dwfOptions2, Options3 = e.dwfOptions3,
            SubEntries = e.dwSubEntries, RedialCount = e.dwRedialCount, HasAlternates = e.dwAlternateOffset != 0,
            DeviceType = device, Host = host,
            HasExternalHooks = script.Length + custom.Length + autodial.Length + function.Length +
                prerequisitePbk.Length + prerequisiteEntry.Length != 0
        };
    }

    internal static bool Text(ReadOnlySpan<char> text, out string value)
    {
        value = string.Empty;
        int end = text.IndexOf('\0');
        if (end < 0) return false;
        foreach (char c in text[..end]) if (char.IsControl(c) || char.IsSurrogate(c)) return false;
        value = new string(text[..end]);
        return true;
    }
}
