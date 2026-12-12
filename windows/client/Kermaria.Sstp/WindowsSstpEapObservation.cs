using System.Security;

namespace Kermaria.Sstp;

public sealed class SstpEapObservationRequest
{
    public required string PhonebookPath { get; init; }
    public required string PhonebookSha256 { get; init; }
    public required string EntryName { get; init; }
    public required Guid EntryId { get; init; }
    public required string Server { get; init; }
    public required string EapConfigurationSha256 { get; init; }
    public required nint RasHandle { get; init; }
    public required ulong WindowsLogonLuid { get; init; }
    public required byte EapType { get; init; }
    public override string ToString() => "SstpEapObservationRequest";
}

public enum SstpEapObservationStatus { Observed, ProfileOrEapRefused, WitnessUnavailable, SessionDiverged }

public sealed record SstpEapObservationResult(SstpEapObservationStatus Status, Guid? CorrelationId = null)
{
    public override string ToString() => Status.ToString();
}

/// <summary>Correlates a protected PBK entry, a live RAS handle and its negotiated EAP method.</summary>
/// <remarks>This read-only witness is not exclusivity, interface ownership or a dial permit.</remarks>
public static class WindowsSstpEapObservation
{
    public static SstpEapObservationResult Read(SstpEapObservationRequest request, CancellationToken token = default)
    {
        if (!OperatingSystem.IsWindows() || !WindowsSstpInspector.ValidPhonebookPath(request.PhonebookPath) ||
            !WindowsSstpInspector.ValidEntryName(request.EntryName) || !WindowsSstpInspector.ValidHost(request.Server) ||
            request.EntryId == Guid.Empty || request.EapType == 0 || request.RasHandle is 0 or -1 || request.WindowsLogonLuid == 0 ||
            !SstpEapConfiguration.ValidDigest(request.PhonebookSha256) ||
            !SstpEapConfiguration.ValidDigest(request.EapConfigurationSha256))
            return new(SstpEapObservationStatus.ProfileOrEapRefused);
        token.ThrowIfCancellationRequested();
        try
        {
            using var phonebook = PhonebookLease.Open(request.PhonebookPath, request.PhonebookSha256, token);
            var expected = Convert.FromHexString(request.EapConfigurationSha256);
            if (SstpEapConfiguration.VerifyPinned(
                    request.PhonebookPath, request.EntryName, request.EntryId, request.Server, expected, phonebook, token)
                != SstpEapConfigurationStatus.Matched)
                return new(SstpEapObservationStatus.ProfileOrEapRefused);
            var adapter = new NativeRasDialAdapter();
            return ReadStable(request, RasConnectionWitnessReader.Read, adapter.Status, adapter.Projection,
                phonebook.StillMatches, token);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or SecurityException or ArgumentException or NotSupportedException or DllNotFoundException or EntryPointNotFoundException)
        {
            return new(SstpEapObservationStatus.WitnessUnavailable);
        }
    }

    internal static SstpEapObservationResult ReadStable(SstpEapObservationRequest request,
        Func<IReadOnlyList<RasConnectionWitness>?> snapshot, Func<nint, DialStatus> status,
        Func<nint, DialProjection> projection, Func<bool> stillPinned, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!stillPinned()) return new(SstpEapObservationStatus.ProfileOrEapRefused);
        var first = Match(request, snapshot());
        if (first is null) return new(SstpEapObservationStatus.WitnessUnavailable);
        var link = status(request.RasHandle);
        if (link.Error != 0 || link.ConnectionError != 0 || link.State != SstpDialLifecycle.Connected)
            return new(SstpEapObservationStatus.SessionDiverged);
        var observed = projection(request.RasHandle);
        if (observed.Error != 0 || !observed.IsPpp || observed.Ipv4Error != 0 || observed.Multilink ||
            !observed.ClientUsesEap || observed.EapTypeId != request.EapType ||
            !PrivateIpv4Prefix.IsPrivateCanonical(observed.ClientIpv4, 32))
            return new(SstpEapObservationStatus.SessionDiverged);
        token.ThrowIfCancellationRequested();
        if (status(request.RasHandle) != link || projection(request.RasHandle) != observed ||
            Match(request, snapshot()) != first)
            return new(SstpEapObservationStatus.SessionDiverged);
        if (!stillPinned()) return new(SstpEapObservationStatus.ProfileOrEapRefused);
        token.ThrowIfCancellationRequested();
        return new(SstpEapObservationStatus.Observed, first.CorrelationId);
    }

    private static RasConnectionWitness? Match(SstpEapObservationRequest request, IReadOnlyList<RasConnectionWitness>? rows) =>
        RasConnectionWitnessReader.MatchExact(rows, request.RasHandle, request.EntryId, request.WindowsLogonLuid,
            request.EntryName, request.PhonebookPath);
}
