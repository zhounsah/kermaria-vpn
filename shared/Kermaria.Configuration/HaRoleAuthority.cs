using System.Security.Cryptography;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;

[assembly: InternalsVisibleTo("TcpIngress.Tests")]

namespace Kermaria.Configuration;

public enum HaExclusiveRole { Configuration = 1, IngressVip = 2 }
public enum HaLocalRolePhase { Initial = 1, Held = 2, Fencing = 3, Released = 4 }

public sealed record HaRoleTopology(string ClusterId, ulong Generation, string LocalNode, string PeerNode,
    string ConfigurationOwner, string IngressOwner);

public sealed record HaRoleState(string ClusterId, ulong Generation, string LocalNode, string PeerNode,
    HaExclusiveRole Role, ulong Epoch, string Holder, HaLocalRolePhase Phase, Guid Transfer);

public sealed record HaRoleChallenge(string ClusterId, ulong Generation, HaExclusiveRole Role, ulong Epoch,
    string Recipient, string Responder, string Nonce);

/// <summary>An exclusion assertion exchanged only through an authenticated channel pinned to the peer node.</summary>
public sealed record HaRoleExclusion(HaRoleChallenge Challenge, Guid Transfer);

/// <summary>Durable cooperative handoff for two independent roles. An on-disk holder is never a live permit.</summary>
public sealed class HaRoleAuthority
{
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };
    private readonly string directory;
    private readonly HaRoleTopology topology;
    private readonly bool machineOwned;

    public HaRoleAuthority(string directory, HaRoleTopology topology) : this(directory, topology, true) { }

    internal HaRoleAuthority(string directory, HaRoleTopology topology, bool machineOwned)
    {
        ArgumentNullException.ThrowIfNull(topology);
        if (!Path.IsPathFullyQualified(directory) || !Identifier(topology.ClusterId) || topology.Generation == 0 ||
            !Identifier(topology.LocalNode) || !Identifier(topology.PeerNode) ||
            string.Equals(topology.LocalNode, topology.PeerNode, StringComparison.OrdinalIgnoreCase) ||
            !Member(topology.ConfigurationOwner) || !Member(topology.IngressOwner))
            throw new ArgumentException("Invalid HA authority identity.");
        this.directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        this.topology = topology;
        this.machineOwned = machineOwned;

        bool Member(string value) => value == topology.LocalNode || value == topology.PeerNode;
    }

    /// <summary>Set an explicit initial designation in a new journal in a pre-protected directory.</summary>
    public void Initialize(HaExclusiveRole role) =>
        HaRoleJournal.Initialize(JournalPath(role), Encode(Initial(role)), machineOwned);

    public HaRoleState Read(HaExclusiveRole role)
    {
        using var journal = Open(role);
        return Current(journal, role);
    }

    /// <summary>Read the role or confirm that its journal has not been initialized in valid storage.</summary>
    public HaRoleState? ReadIfInitialized(HaExclusiveRole role)
    {
        if (JournalExists(directory, role)) return Read(role);
        FileAttributes attributes;
        try { attributes = File.GetAttributes(directory); }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            string parent = Path.GetDirectoryName(directory) ?? throw new InvalidDataException("Journal parent required.");
            StorageSecurity.Verify(parent, false);
            return null;
        }
        if (!attributes.HasFlag(FileAttributes.Directory))
            throw new InvalidDataException("The authority path is not a directory.");
        HaRoleJournal.VerifyDirectory(JournalPath(role), machineOwned);
        return null;
    }

    /// <summary>Return whether an entry exists at the role journal path; this does not validate the journal or acquire a lock.
    /// Missing paths return false; access and other filesystem errors propagate. A directory or link at the path counts as present.</summary>
    public static bool JournalExists(string directory, HaExclusiveRole role)
    {
        ArgumentNullException.ThrowIfNull(directory);
        if (!Path.IsPathFullyQualified(directory)) throw new ArgumentException("Absolute directory required.", nameof(directory));
        string path = Path.Combine(Path.GetFullPath(directory), RoleName(role) + ".journal");
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    /// <summary>
    /// Obtain a live exclusive permit after a fresh proof from the configured peer.
    /// The exchange must authenticate that peer before passing the response to this authority.
    /// </summary>
    public Task<HaRoleLease> AcquireAsync(HaExclusiveRole role,
        Func<HaRoleChallenge, CancellationToken, Task<HaRoleExclusion?>> exchange, CancellationToken cancellation) =>
        AcquireAsync(role, exchange, cancellation, expectedCurrent: null);

    /// <summary>Obtain a fresh permit only if the specified durable state is still current.</summary>
    public Task<HaRoleLease> AcquireAsync(HaExclusiveRole role,
        Func<HaRoleChallenge, CancellationToken, Task<HaRoleExclusion?>> exchange, CancellationToken cancellation,
        HaRoleState? expectedCurrent) =>
        AcquireCoreAsync(role, exchange, cancellation, expectedCurrent, proofCurrent: null, beforeCommit: null);

    /// <summary>Acquire with a receipt from the independently pinned authority that maintains the named peer's exclusion.</summary>
    public Task<HaRoleLease> AcquireAfterExternalExclusionAsync(HaRoleState expected, string resourceSha256,
        ReadOnlyMemory<byte> signingKey, Func<HaExternalExclusionChallenge, CancellationToken, Task<HaExternalExclusionEnvelope?>> request,
        Action<HaExternalExclusionReceipt> auditVerified, CancellationToken stop, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(auditVerified);
        stop.ThrowIfCancellationRequested();
        if (expected.ClusterId != topology.ClusterId || expected.Generation != topology.Generation ||
            expected.LocalNode != topology.LocalNode || expected.PeerNode != topology.PeerNode ||
            !(expected.Holder == topology.LocalNode && expected.Phase == HaLocalRolePhase.Held ||
                expected.Holder == topology.PeerNode && expected.Phase is HaLocalRolePhase.Initial or HaLocalRolePhase.Released) ||
            resourceSha256 is not { Length: 64 } || !resourceSha256.All(char.IsAsciiHexDigitLower))
            throw new InvalidOperationException("The current authority is not eligible for external exclusion.");
        HaExternalExclusionVerifier.ValidateSigningKey(signingKey.Span);
        byte[] pinnedKey = signingKey.ToArray();
        var clock = time ?? TimeProvider.System;
        HaExternalExclusionReceipt? verified = null;
        bool resuming = expected.Holder == topology.LocalNode;
        return AcquireCoreAsync(expected.Role, async (proof, cancellation) =>
        {
            var challenge = new HaExternalExclusionChallenge(proof.ClusterId, proof.Generation, proof.Role, proof.Recipient,
                expected.Holder, proof.Responder, expected.Epoch, expected.Transfer, proof.Epoch, proof.Nonce, resourceSha256);
            var envelope = await request(challenge, cancellation).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            if (envelope is null) return null;
            var receipt = HaExternalExclusionVerifier.Verify(envelope, challenge, pinnedKey, clock.GetUtcNow());
            verified = receipt;
            return new HaRoleExclusion(proof, resuming ? expected.Transfer : receipt.OperationId);
        }, stop, expected,
            () => verified is not null && HaExternalExclusionVerifier.IsCurrent(verified, clock.GetUtcNow()),
            () => auditVerified(verified ?? throw new InvalidOperationException("Verified exclusion is missing.")));
    }

    private async Task<HaRoleLease> AcquireCoreAsync(HaExclusiveRole role,
        Func<HaRoleChallenge, CancellationToken, Task<HaRoleExclusion?>> exchange, CancellationToken cancellation,
        HaRoleState? expectedCurrent, Func<bool>? proofCurrent, Action? beforeCommit)
    {
        ArgumentNullException.ThrowIfNull(exchange);
        cancellation.ThrowIfCancellationRequested();
        var permit = LockPermit(role);
        try
        {
            var seen = Read(role);
            if (expectedCurrent is not null && seen != expectedCurrent)
                throw new InvalidOperationException("The expected authority changed before acquisition.");
            if (seen.Phase == HaLocalRolePhase.Fencing)
                throw new InvalidOperationException("Pending local fencing must be resolved.");
            bool resuming = seen.Holder == topology.LocalNode;
            ulong epoch = resuming ? seen.Epoch : checked(seen.Epoch + 1);
            var challenge = new HaRoleChallenge(topology.ClusterId, topology.Generation, role, epoch,
                topology.LocalNode, topology.PeerNode, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            var evidence = await exchange(challenge, timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
            timeout.Token.ThrowIfCancellationRequested();
            if (evidence is null || evidence.Challenge != challenge ||
                (resuming ? evidence.Transfer != seen.Transfer :
                    evidence.Transfer == Guid.Empty || evidence.Transfer == seen.Transfer))
                throw new InvalidOperationException("Peer exclusion for this operation is unverified.");

            timeout.Token.ThrowIfCancellationRequested();
            if (proofCurrent is not null && !proofCurrent())
                throw new InvalidOperationException("Independent exclusion expired before the authority changed.");
            beforeCommit?.Invoke();
            using var journal = Open(role);
            if (Current(journal, role) != seen)
                throw new InvalidOperationException("Authority advanced while waiting for the peer.");
            timeout.Token.ThrowIfCancellationRequested();
            if (proofCurrent is not null && !proofCurrent())
                throw new InvalidOperationException("Independent exclusion expired before the authority changed.");
            var held = seen with { Epoch = epoch, Holder = topology.LocalNode,
                Transfer = evidence.Transfer, Phase = HaLocalRolePhase.Held };
            journal.Append(Encode(held));
            return new HaRoleLease(this, held, permit);
        }
        catch
        {
            permit.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Assert local exclusion for a fresh request from the configured authenticated peer.
    /// The verifier must inspect the actual protected resource, under the same gate as the effect.
    /// </summary>
    public HaRoleExclusion ProveExclusion(HaRoleChallenge request, Func<bool> localEffectExcluded)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(localEffectExcluded);
        ValidateChallenge(request);
        using var permit = LockPermit(request.Role);
        using var journal = Open(request.Role);
        var current = Current(journal, request.Role);
        if (current.Epoch != request.Epoch || current.Holder != request.Recipient ||
            current.Phase is not (HaLocalRolePhase.Initial or HaLocalRolePhase.Released) || !localEffectExcluded())
            throw new InvalidOperationException("Local exclusion is unverified.");
        return new HaRoleExclusion(request, current.Transfer);
    }

    /// <summary>Verify exclusion asynchronously while holding both local authority guards until the callback finishes.</summary>
    public async Task<HaRoleExclusion> ProveExclusionAsync(HaRoleChallenge request,
        Func<CancellationToken, Task<bool>> localEffectExcluded, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(localEffectExcluded);
        stop.ThrowIfCancellationRequested();
        ValidateChallenge(request);
        using var permit = LockPermit(request.Role);
        using var journal = Open(request.Role);
        var current = Current(journal, request.Role);
        if (current.Epoch != request.Epoch || current.Holder != request.Recipient ||
            current.Phase is not (HaLocalRolePhase.Initial or HaLocalRolePhase.Released))
            throw new InvalidOperationException("Local exclusion is unverified.");
        stop.ThrowIfCancellationRequested();
        bool excluded = await localEffectExcluded(stop).ConfigureAwait(false);
        stop.ThrowIfCancellationRequested();
        if (!excluded) throw new InvalidOperationException("Local exclusion is unverified.");
        return new HaRoleExclusion(request, current.Transfer);
    }

    /// <summary>Complete the exact pending handoff only after the local effect is verified absent.</summary>
    public HaRoleState CompleteRelease(HaExclusiveRole role, Guid transfer, Func<bool> localEffectExcluded)
    {
        ArgumentNullException.ThrowIfNull(localEffectExcluded);
        using var permit = LockPermit(role);
        using var journal = Open(role);
        var current = Current(journal, role);
        if (current.Transfer != transfer ||
            current.Phase is not (HaLocalRolePhase.Fencing or HaLocalRolePhase.Released) ||
            !localEffectExcluded())
            throw new InvalidOperationException("Exact local fencing is unverified.");
        if (current.Phase == HaLocalRolePhase.Released) return current;
        var released = current with
        {
            Epoch = checked(current.Epoch + 1),
            Holder = topology.PeerNode,
            Phase = HaLocalRolePhase.Released
        };
        journal.Append(Encode(released));
        return released;
    }

    /// <summary>Complete the exact handoff after asynchronous exclusion under both local authority guards.</summary>
    public async Task<HaRoleState> CompleteReleaseAsync(HaExclusiveRole role, Guid transfer,
        Func<HaRoleState, CancellationToken, Task<bool>> localEffectExcluded, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(localEffectExcluded);
        stop.ThrowIfCancellationRequested();
        using var permit = LockPermit(role);
        using var journal = Open(role);
        var current = Current(journal, role);
        if (current.Transfer != transfer ||
            current.Phase is not (HaLocalRolePhase.Fencing or HaLocalRolePhase.Released))
            throw new InvalidOperationException("Exact local fencing is unverified.");
        stop.ThrowIfCancellationRequested();
        bool excluded = await localEffectExcluded(current, stop).ConfigureAwait(false);
        stop.ThrowIfCancellationRequested();
        if (!excluded) throw new InvalidOperationException("Exact local fencing is unverified.");
        if (current.Phase == HaLocalRolePhase.Released) return current;
        var released = current with
        {
            Epoch = checked(current.Epoch + 1),
            Holder = topology.PeerNode,
            Phase = HaLocalRolePhase.Released
        };
        stop.ThrowIfCancellationRequested();
        journal.Append(Encode(released));
        return released;
    }

    internal T ApplyOnFollower<T>(HaRoleState expected, Func<T> operation)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(operation);
        if (typeof(Task).IsAssignableFrom(typeof(T)) || typeof(T) == typeof(ValueTask) ||
            typeof(T).IsGenericType && typeof(T).GetGenericTypeDefinition() == typeof(ValueTask<>))
            throw new ArgumentException("A synchronous protected operation is required.", nameof(operation));

        using var permit = LockPermit(HaExclusiveRole.Configuration);
        using var journal = Open(HaExclusiveRole.Configuration);
        var current = Current(journal, HaExclusiveRole.Configuration);
        if (current != expected || current.Role != HaExclusiveRole.Configuration ||
            current.Holder != topology.PeerNode ||
            current.Phase is not (HaLocalRolePhase.Initial or HaLocalRolePhase.Released))
            throw new InvalidOperationException("Follower configuration authority is unverified.");
        return operation();
    }

    internal T ExecuteOnColdConfigurationHolder<T>(HaRoleState expected, Func<T> operation)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(operation);
        if (typeof(Task).IsAssignableFrom(typeof(T)) || typeof(T) == typeof(ValueTask) ||
            typeof(T).IsGenericType && typeof(T).GetGenericTypeDefinition() == typeof(ValueTask<>))
            throw new ArgumentException("A synchronous protected operation is required.", nameof(operation));
        using var permit = LockPermit(HaExclusiveRole.Configuration);
        using var journal = Open(HaExclusiveRole.Configuration);
        var current = Current(journal, HaExclusiveRole.Configuration);
        if (current != expected || current.Role != HaExclusiveRole.Configuration ||
            current.Holder != topology.LocalNode || current.Phase != HaLocalRolePhase.Held)
            throw new InvalidOperationException("Cold holder configuration authority is unverified.");
        return operation();
    }

    internal T Execute<T>(HaRoleState held, Func<T> action)
    {
        using var journal = Open(held.Role);
        if (Current(journal, held.Role) != held) throw new InvalidOperationException("Live role authority changed.");
        return action();
    }

    internal bool MatchesDirectory(string expected) => string.Equals(directory,
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(expected)),
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    internal HaRoleState BeginRelease(HaRoleState held)
    {
        using var journal = Open(held.Role);
        if (Current(journal, held.Role) != held || held.Epoch == ulong.MaxValue)
            throw new InvalidOperationException("Live role cannot advance.");
        var fencing = held with { Phase = HaLocalRolePhase.Fencing, Transfer = Guid.NewGuid() };
        journal.Append(Encode(fencing));
        return fencing;
    }

    private HaRoleState Initial(HaExclusiveRole role) => new(topology.ClusterId, topology.Generation,
        topology.LocalNode, topology.PeerNode, role, 1,
        role switch
        {
            HaExclusiveRole.Configuration => topology.ConfigurationOwner,
            HaExclusiveRole.IngressVip => topology.IngressOwner,
            _ => throw new ArgumentOutOfRangeException(nameof(role))
        }, HaLocalRolePhase.Initial, Guid.Empty);

    private void ValidateChallenge(HaRoleChallenge request)
    {
        if (request.ClusterId != topology.ClusterId || request.Generation != topology.Generation ||
            request.Recipient != topology.PeerNode || request.Responder != topology.LocalNode ||
            request.Epoch == 0 || request.Nonce is not { Length: 64 } || !request.Nonce.All(Uri.IsHexDigit))
            throw new InvalidOperationException("Challenge scope is invalid.");
    }

    private HaRoleState Current(HaRoleJournal.Session journal, HaExclusiveRole role)
    {
        var current = Initial(role);
        bool initial = true;
        foreach (var record in journal.Records)
        {
            var next = JsonSerializer.Deserialize<HaRoleState>(record, Wire) ??
                throw new InvalidDataException("Missing HA authority record.");
            if (initial ? next != current : !ValidTransition(current, next))
                throw new InvalidDataException("Invalid HA authority transition.");
            initial = false;
            current = next;
        }
        return current;
    }

    private bool ValidTransition(HaRoleState previous, HaRoleState next)
    {
        if (next.ClusterId != previous.ClusterId || next.Generation != previous.Generation ||
            next.LocalNode != previous.LocalNode || next.PeerNode != previous.PeerNode || next.Role != previous.Role)
            return false;
        bool advances = previous.Epoch < ulong.MaxValue && next.Epoch == previous.Epoch + 1;
        return next.Phase switch
        {
            HaLocalRolePhase.Held when next.Holder == topology.LocalNode =>
                previous.Holder == topology.LocalNode
                    ? previous.Phase is HaLocalRolePhase.Initial or HaLocalRolePhase.Held &&
                        next.Epoch == previous.Epoch && next.Transfer == previous.Transfer
                    : previous.Phase is HaLocalRolePhase.Initial or HaLocalRolePhase.Released &&
                        advances && next.Transfer != Guid.Empty && next.Transfer != previous.Transfer,
            HaLocalRolePhase.Fencing => previous.Phase == HaLocalRolePhase.Held &&
                next.Holder == previous.Holder && next.Epoch == previous.Epoch &&
                next.Transfer != Guid.Empty && next.Transfer != previous.Transfer,
            HaLocalRolePhase.Released => previous.Phase == HaLocalRolePhase.Fencing &&
                next.Holder == topology.PeerNode && advances && next.Transfer == previous.Transfer,
            _ => false
        };
    }

    private HaRoleJournal.Session Open(HaExclusiveRole role) => HaRoleJournal.Open(JournalPath(role), machineOwned);
    private string JournalPath(HaExclusiveRole role) => Path.Combine(directory, RoleName(role) + ".journal");
    private FileStream LockPermit(HaExclusiveRole role) =>
        HaRoleJournal.LockPermit(Path.Combine(directory, RoleName(role) + ".permit"), machineOwned);

    private static string RoleName(HaExclusiveRole role) => role switch
    {
        HaExclusiveRole.Configuration => "ha-v1-configuration",
        HaExclusiveRole.IngressVip => "ha-v1-ingress-vip",
        _ => throw new ArgumentOutOfRangeException(nameof(role))
    };

    private static byte[] Encode(HaRoleState value) => JsonSerializer.SerializeToUtf8Bytes(value, Wire);
    private static bool Identifier(string? value) => value is { Length: > 0 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}

/// <summary>A process-bound permit. Disposing it releases the local handle, keeping the durable designation.</summary>
public sealed class HaRoleLease : IDisposable
{
    private readonly object gate = new();
    private readonly HaRoleAuthority authority;
    private FileStream? permit;
    public HaRoleState State { get; }
    public bool IsLive { get { lock (gate) return permit is not null; } }

    internal bool IsConfigurationFor(string directory) => State.Role == HaExclusiveRole.Configuration &&
        authority.MatchesDirectory(directory);

    internal HaRoleLease(HaRoleAuthority authority, HaRoleState held, FileStream permit)
    {
        this.authority = authority;
        this.permit = permit;
        State = held;
    }

    /// <summary>Run a synchronous protected operation while both local authority guards are held.</summary>
    public T Execute<T>(Func<T> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        // A task would outlive the synchronous guard.
        if (typeof(Task).IsAssignableFrom(typeof(T)) || typeof(T) == typeof(ValueTask) ||
            typeof(T).IsGenericType && typeof(T).GetGenericTypeDefinition() == typeof(ValueTask<>))
            throw new ArgumentException("A synchronous protected operation is required.", nameof(action));
        lock (gate)
        {
            RequirePermit();
            return authority.Execute(State, action);
        }
    }

    public HaRoleState BeginRelease() => BeginRelease(() => true);

    public HaRoleState BeginRelease(Func<bool> unchanged)
    {
        ArgumentNullException.ThrowIfNull(unchanged);
        lock (gate)
        {
            RequirePermit();
            if (!unchanged()) throw new InvalidOperationException("Protected resource changed before release.");
            try { return authority.BeginRelease(State); }
            finally { DisposePermit(); }
        }
    }

    private void RequirePermit() => ObjectDisposedException.ThrowIf(permit is null, this);

    public void Dispose()
    {
        lock (gate) DisposePermit();
    }

    private void DisposePermit()
    {
        permit?.Dispose();
        permit = null;
    }
}
