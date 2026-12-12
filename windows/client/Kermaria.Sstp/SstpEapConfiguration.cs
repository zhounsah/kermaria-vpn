using System.Security;
using System.Security.Cryptography;
using Windows.Win32;
using Windows.Win32.Foundation;

namespace Kermaria.Sstp;

public enum SstpEapConfigurationStatus { Matched, InvalidInput, ProfileRefused, EapUnavailable, EapMismatch }

/// <summary>Read-only comparison with the connection data expected by a verified stage.</summary>
/// <remarks>
/// This compares the bytes selected by the protected PBK entry. It establishes
/// neither the EAP identity actually consumed nor authorization to dial.
/// </remarks>
public static class SstpEapConfiguration
{
    internal const uint MaximumBytes = 64 * 1024;

    public static SstpEapConfigurationStatus Verify(string phonebook, string phonebookSha256, string entry,
        Guid entryId, string server, string expectedConfigurationSha256, CancellationToken token = default)
    {
        if (!OperatingSystem.IsWindows() ||
            !WindowsSstpInspector.ValidPhonebookPath(phonebook) ||
            !WindowsSstpInspector.ValidEntryName(entry) || !WindowsSstpInspector.ValidHost(server) ||
            entryId == Guid.Empty || !ValidDigest(phonebookSha256) || !ValidDigest(expectedConfigurationSha256))
            return SstpEapConfigurationStatus.InvalidInput;
        token.ThrowIfCancellationRequested();
        try
        {
            using var lease = PhonebookLease.Open(phonebook, phonebookSha256, token);
            return VerifyPinned(phonebook, entry, entryId, server, Convert.FromHexString(expectedConfigurationSha256), lease, token);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException or ArgumentException or NotSupportedException)
        {
            return SstpEapConfigurationStatus.ProfileRefused;
        }
    }

    internal static SstpEapConfigurationStatus VerifyPinned(string phonebook, string entry, Guid entryId,
        string server, byte[] expected, PhonebookLease lease, CancellationToken token)
    {
        var entryInfo = NativeEntryReader.Read(phonebook, entry);
        token.ThrowIfCancellationRequested();
        if (!lease.StillMatches() || entryInfo.Entry is null || !EntryPolicy.Matches(entryInfo.Entry, entryId, server))
            return SstpEapConfigurationStatus.ProfileRefused;
        return CompareEntryData(phonebook, entry, expected, lease.StillMatches, token);
    }

    internal static unsafe SstpEapConfigurationStatus CompareEntryData(string phonebook, string entry,
        byte[] expected, Func<bool> phonebookStillMatches, CancellationToken token)
    {
        try
        {
            return Compare(expected, phonebookStillMatches, Read, token);

            uint Read(byte* data, uint* bytes)
            {
                fixed (char* name = entry)
                fixed (char* path = phonebook)
                    return PInvoke.RasGetCustomAuthData(new PCWSTR(path), new PCWSTR(name), data, bytes);
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        { return SstpEapConfigurationStatus.EapUnavailable; }
    }

    internal unsafe delegate uint DataReader(byte* data, uint* bytes);

    internal static unsafe SstpEapConfigurationStatus Compare(ReadOnlySpan<byte> expected,
        Func<bool> phonebookStillMatches, DataReader read, CancellationToken token)
    {
        if (expected.Length != 32) return SstpEapConfigurationStatus.InvalidInput;
        token.ThrowIfCancellationRequested();
        if (!phonebookStillMatches()) return SstpEapConfigurationStatus.ProfileRefused;
        uint length = 0;
        uint query = read(null, &length);
        token.ThrowIfCancellationRequested();
        if (!phonebookStillMatches()) return SstpEapConfigurationStatus.ProfileRefused;
        if (query is not (0 or NativeEntryReader.BufferTooSmall) || length is 0 or > MaximumBytes)
            return SstpEapConfigurationStatus.EapUnavailable;
        byte[] buffer = new byte[checked((int)length)];
        try
        {
            uint written = length;
            fixed (byte* bytes = buffer)
                query = read(bytes, &written);
            token.ThrowIfCancellationRequested();
            if (!phonebookStillMatches()) return SstpEapConfigurationStatus.ProfileRefused;
            if (query != 0 || written != length) return SstpEapConfigurationStatus.EapUnavailable;
            return CryptographicOperations.FixedTimeEquals(SHA256.HashData(buffer), expected)
                ? SstpEapConfigurationStatus.Matched : SstpEapConfigurationStatus.EapMismatch;
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    internal static bool ValidDigest(string? hash) => hash is { Length: 64 } && hash.All(Uri.IsHexDigit);
}
