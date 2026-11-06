namespace Kermaria.Sstp;

// Selection data from a future trusted caller. Neither typed prefixes nor interface IDs authorize anything.
public sealed class RouteSnapshotRequest
{
    public ulong InterfaceLuid { get; }
    public uint InterfaceIndex { get; }
    private readonly PrivateIpv4Prefix[] prefixes;
    internal ReadOnlySpan<PrivateIpv4Prefix> Prefixes => prefixes;

    public RouteSnapshotRequest(ulong interfaceLuid, uint interfaceIndex, params PrivateIpv4Prefix[] expectedPrefixes)
    {
        InterfaceLuid = interfaceLuid;
        InterfaceIndex = interfaceIndex;
        // Never retain a caller-owned array or enumerate an unbounded caller-provided collection.
        prefixes = expectedPrefixes is { Length: > 0 and <= 64 } ? (PrivateIpv4Prefix[])expectedPrefixes.Clone() : [];
    }
    public override string ToString() => "RouteSnapshotRequest [masqué]";
}

public enum RouteObservationState { Unknown, ExpectedRoutesObserved, ExpectedRoutesMissing }
public enum RouteObservationReason
{
    None, InvalidRequest, Cancelled, UnsupportedPlatform, NativeUnavailable, TableTooLarge,
    MalformedTable, InterfaceMismatch, RejectedRoute, UnexpectedRoute, AmbiguousRoutes
}

public sealed class RouteSnapshotResult
{
    public RouteObservationState State { get; }
    public RouteObservationReason Reason { get; }
    public uint? NativeError { get; }
    public int? SnapshotEntryCount { get; }
    public bool LaunchEnabled => false;
    public SstpConnectionState Connection => SstpConnectionState.Unknown;
    internal RouteSnapshotResult(RouteObservationState state, RouteObservationReason reason,
        uint? error = null, int? count = null)
    { State = state; Reason = reason; NativeError = error; SnapshotEntryCount = count; }
    internal static RouteSnapshotResult Unknown(RouteObservationReason reason, uint? error = null) =>
        new(RouteObservationState.Unknown, reason, error);
    public override string ToString() => $"RouteSnapshotResult {State}/{Reason}";
}

public sealed class WindowsRouteSnapshotObserver
{
    private readonly IRouteTableApi api;
    public WindowsRouteSnapshotObserver() : this(new WindowsRouteTableApi()) { }
    internal WindowsRouteSnapshotObserver(IRouteTableApi api) { this.api = api; }

    public RouteSnapshotResult Observe(RouteSnapshotRequest request, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested) return RouteSnapshotResult.Unknown(RouteObservationReason.Cancelled);
        if (!ValidRequest(request)) return RouteSnapshotResult.Unknown(RouteObservationReason.InvalidRequest);
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
            return RouteSnapshotResult.Unknown(RouteObservationReason.UnsupportedPlatform);
        try
        {
            // Reconcile both sides of the snapshot; this detects some races, not atomic ownership.
            uint error = api.ResolveIndex(request.InterfaceLuid, out uint index);
            cancellationToken.ThrowIfCancellationRequested();
            if (error != 0) return RouteSnapshotResult.Unknown(RouteObservationReason.NativeUnavailable, error);
            if (index != request.InterfaceIndex) return RouteSnapshotResult.Unknown(RouteObservationReason.InterfaceMismatch);
            var read = NativeRouteTableReader.Read(api, cancellationToken);
            if (read.Rows is null) return RouteSnapshotResult.Unknown(read.Reason, read.Error);
            error = api.ResolveIndex(request.InterfaceLuid, out index);
            cancellationToken.ThrowIfCancellationRequested();
            if (error != 0) return RouteSnapshotResult.Unknown(RouteObservationReason.NativeUnavailable, error);
            if (index != request.InterfaceIndex) return RouteSnapshotResult.Unknown(RouteObservationReason.InterfaceMismatch);
            var result = Evaluate(request, read.Rows);
            cancellationToken.ThrowIfCancellationRequested();
            return result;
        }
        catch (OperationCanceledException) { return RouteSnapshotResult.Unknown(RouteObservationReason.Cancelled); }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or
            System.Runtime.InteropServices.MarshalDirectiveException or OverflowException or OutOfMemoryException)
        { return RouteSnapshotResult.Unknown(RouteObservationReason.NativeUnavailable); }
    }

    internal static bool ValidRequest(RouteSnapshotRequest? request)
    {
        if (request is null || request.InterfaceLuid == 0 || request.InterfaceIndex == 0 || request.Prefixes.Length == 0) return false;
        var prefixes = request.Prefixes;
        for (int i = 0; i < prefixes.Length; i++)
        {
            if (prefixes[i] is null) return false;
            for (int j = 0; j < i; j++)
                if (PrivateIpv4Prefix.Overlaps(prefixes[i].Network, prefixes[i].Length, prefixes[j].Network, prefixes[j].Length)) return false;
        }
        return true;
    }

    internal static RouteSnapshotResult Evaluate(RouteSnapshotRequest request, RouteRow[] rows)
    {
        var expected = request.Prefixes;
        var found = new bool[expected.Length];
        foreach (var row in rows)
        {
            bool sameLuid = row.InterfaceLuid == request.InterfaceLuid;
            bool sameIndex = row.InterfaceIndex == request.InterfaceIndex;
            if (sameLuid != sameIndex) return RouteSnapshotResult.Unknown(RouteObservationReason.InterfaceMismatch);
            int match = -1;
            for (int i = 0; i < expected.Length; i++)
            {
                if (sameLuid && row.Network == expected[i].Network && row.Length == expected[i].Length) match = i;
                // A default on another interface is normal. Any other overlapping route is conservative ambiguity,
                // even when Windows could break the tie by prefix length or metric. No best-route inference.
                if (!sameLuid && row.Length != 0 && PrivateIpv4Prefix.Overlaps(row.Network, row.Length, expected[i].Network, expected[i].Length))
                    return RouteSnapshotResult.Unknown(RouteObservationReason.AmbiguousRoutes);
            }
            if (!sameLuid) continue;
            if (!PrivateIpv4Prefix.IsPrivateCanonical(row.Network, row.Length) || row.Loopback || row.ValidLifetime == 0)
                return RouteSnapshotResult.Unknown(RouteObservationReason.RejectedRoute);
            if (match < 0) return RouteSnapshotResult.Unknown(RouteObservationReason.UnexpectedRoute);
            if (found[match]) return RouteSnapshotResult.Unknown(RouteObservationReason.AmbiguousRoutes);
            found[match] = true;
        }
        return new(found.All(x => x) ? RouteObservationState.ExpectedRoutesObserved : RouteObservationState.ExpectedRoutesMissing,
            RouteObservationReason.None, count: rows.Length);
    }
}
