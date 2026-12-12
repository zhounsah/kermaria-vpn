using System.Security;

namespace Kermaria.Sstp;

// These values are explicit input from a future trusted DEV policy authority, not an authority themselves.
// Deliberately not a record: generated ToString must never print a phonebook or identity.
public sealed class SstpInspectionRequest
{
    public required string Scope { get; init; }
    public required string ApprovalReference { get; init; }
    public required string PhonebookPath { get; init; }
    public required string PhonebookSha256 { get; init; }
    public required string EntryName { get; init; }
    public required Guid EntryId { get; init; }
    public required string ApprovedDevHost { get; init; }
    public override string ToString() => "SstpInspectionRequest [masqué]";
}

public enum InspectionCode
{
    InvalidRequest, Cancelled, UnsupportedPlatform, PhonebookUnavailable, ProvenanceRejected,
    NativeUnavailable, EntryRejected, ConfigurationMatchesLaunchDisabled
}

// There is deliberately no Connected, no session handle, and no launch permit in this slice.
public enum SstpConnectionState { Unknown }
public sealed record SstpInspectionResult(InspectionCode Code, uint? NativeError = null)
{
    public bool LaunchEnabled => false;
    public SstpConnectionState Connection => SstpConnectionState.Unknown;
}

public sealed class WindowsSstpInspector
{
    public SstpInspectionResult Inspect(SstpInspectionRequest request, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested) return new(InspectionCode.Cancelled);
        if (!ValidRequest(request)) return new(InspectionCode.InvalidRequest);
        if (!OperatingSystem.IsWindows()) return new(InspectionCode.UnsupportedPlatform);
        try
        {
            using var lease = PhonebookLease.Open(request.PhonebookPath, request.PhonebookSha256, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            var read = NativeEntryReader.Read(request.PhonebookPath, request.EntryName);
            cancellationToken.ThrowIfCancellationRequested();
            // Detection only: Windows reopens the path; this is not an atomic provenance guarantee.
            if (!lease.StillMatches()) return new(InspectionCode.ProvenanceRejected);
            if (read.Entry is null) return new(InspectionCode.NativeUnavailable, read.Error);
            return new(EntryPolicy.Matches(read.Entry, request)
                ? InspectionCode.ConfigurationMatchesLaunchDisabled : InspectionCode.EntryRejected);
        }
        catch (OperationCanceledException) { return new(InspectionCode.Cancelled); }
        catch (SecurityException) { return new(InspectionCode.ProvenanceRejected); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        { return new(InspectionCode.PhonebookUnavailable); }
        // No exception text, paths, endpoints, usernames or raw RAS structures are published.
    }

    internal static bool ValidRequest(SstpInspectionRequest? r)
    {
        if (r is null || r.Scope != "LAB_ONLY" || !Token(r.ApprovalReference, 96) ||
            !ValidEntryName(r.EntryName) || !r.EntryName.StartsWith("LAB_ONLY-", StringComparison.Ordinal) ||
            r.EntryId == Guid.Empty || !ValidHost(r.ApprovedDevHost) ||
            r.PhonebookSha256 is not { Length: 64 } || !r.PhonebookSha256.All(Uri.IsHexDigit)) return false;
        return ValidPhonebookPath(r.PhonebookPath);
    }

    internal static bool ValidPhonebookPath(string? p) =>
        // No default phonebook, UNC, device namespace, ADS, relative paths or lexical traversal.
        p is { Length: >= 8 and <= 240 } && char.IsAsciiLetter(p[0]) && p[1] == ':' && p[2] == '\\' &&
            !p[2..].Contains(':') && !p.Contains('/') && !p.Any(char.IsControl) &&
            p.EndsWith(".pbk", StringComparison.OrdinalIgnoreCase) &&
            p.Split('\\').Skip(1).All(s => s.Length > 0 && s != "." && s != ".." && !s.EndsWith(' ') && !s.EndsWith('.')) &&
            CanonicalPath(p);

    internal static bool ValidEntryName(string? name) => Token(name, 256);

    private static bool CanonicalPath(string path)
    {
        try { return string.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase); }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or System.Security.SecurityException) { return false; }
    }

    private static bool Token(string? s, int maximum) => s is { Length: > 0 } && s.Length <= maximum &&
        s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

    internal static bool ValidHost(string? host) => host is { Length: >= 3 and <= 253 } &&
        host.Contains('.') && !System.Net.IPAddress.TryParse(host, out _) &&
        host.Split('.').All(label => label is { Length: >= 1 and <= 63 } &&
            char.IsAsciiLetterOrDigit(label[0]) && char.IsAsciiLetterOrDigit(label[^1]) &&
            label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));
}
