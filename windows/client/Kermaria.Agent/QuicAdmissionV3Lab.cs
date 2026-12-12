using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Diagnostics;
using System.IO;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

// Asserted by the authenticated KVP4 channel. This carries no network grant.
internal sealed record DirectoryAdmissionIdentity(byte Layer, ImmutableArray<byte> SubjectHash,
    ImmutableArray<byte> Nonce);

// Admission assertions from the authenticated transport. This does not
// independently verify a signed network policy or grant.
internal sealed class QuicAdmissionV3Lab
{
    private const int FixedResponseSize = 102;
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);
    private readonly byte[] mac, sessionId;
    private readonly string organization, hub;
    private readonly object clockLock = new();
    private readonly long admissionTimestamp, admissionRemainingMilliseconds;
    private long lastWallMilliseconds, lastTimestamp;
    private bool clockFailed;
    internal ReadOnlyMemory<byte> Mac => mac;
    internal string Organization => organization;
    internal ReadOnlyMemory<byte> SessionId => sessionId;
    internal ushort Vlan { get; }
    internal uint Port { get; }
    internal ulong Revision { get; }
    internal ulong ExpiresAtUnixSeconds { get; }
    internal DirectoryAdmissionIdentity? DirectoryIdentity { get; }
    internal PasswordNetworkGrant? PasswordGrant { get; private set; }

    internal void AttachPasswordGrant(PasswordNetworkGrant grant)
    {
        if (DirectoryIdentity is not { Layer: 3 } || PasswordGrant is not null)
            throw new AuthenticationException("Droit réseau Password inattendu");
        PasswordGrant = grant;
    }

    private QuicAdmissionV3Lab(byte[] mac, byte[] sessionId, ushort vlan, uint port,
        ulong revision, ulong expiresAt, long nowUnixSeconds, long timestamp, string organization, string hub,
        DirectoryAdmissionIdentity? directoryIdentity = null)
    {
        this.mac = mac; this.sessionId = sessionId;
        this.organization = organization; this.hub = hub;
        Vlan = vlan; Port = port; Revision = revision; ExpiresAtUnixSeconds = expiresAt;
        DirectoryIdentity = directoryIdentity;
        admissionTimestamp = timestamp; lastTimestamp = timestamp;
        lastWallMilliseconds = checked(nowUnixSeconds * 1000);
        // Parse receives whole seconds. Round admission time upward to avoid
        // granting the fractional second already elapsed at receipt.
        ulong remainingSeconds = expiresAt - (ulong)nowUnixSeconds - 1;
        admissionRemainingMilliseconds = remainingSeconds > (ulong)(long.MaxValue / 1000)
            ? long.MaxValue : checked((long)remainingSeconds * 1000);
    }

    // KVP4 is also a server assertion. It is never an independent policy proof.
    internal static QuicAdmissionV3Lab FromV4(byte[] mac, byte[] sessionId, ushort vlan, uint port,
        ulong revision, ulong expiresAt, string organization, string hub,
        DirectoryAdmissionIdentity? directoryIdentity = null)
    {
        long timestamp = Stopwatch.GetTimestamp();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (!Stopwatch.IsHighResolution || mac.Length != 6 || mac.All(b => b == 0) || (mac[0] & 1) != 0 ||
            sessionId.Length != 16 || sessionId.All(b => b == 0) || vlan is < 1 or > 4094 ||
            port == 0 || revision == 0 || now < 0 || expiresAt <= (ulong)now)
            throw new AuthenticationException("Admission KVP4 invalide ou expirée");
        return new(mac, sessionId, vlan, port, revision, expiresAt, now, timestamp, organization, hub, directoryIdentity);
    }

    internal static byte[] Request(string organization, string hub, ReadOnlySpan<byte> nonce)
    {
        _ = QuicAdmissionLab.Request(organization, hub);
        if (nonce.Length != 16 || nonce.ToArray().All(b => b == 0))
            throw new ArgumentException("Nonce d'admission LAB_ONLY invalide", nameof(nonce));
        var request = new byte[24 + organization.Length + hub.Length];
        "KVP3"u8.CopyTo(request);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(4), 3);
        request[6] = checked((byte)organization.Length);
        request[7] = checked((byte)hub.Length);
        nonce.CopyTo(request.AsSpan(8));
        Encoding.ASCII.GetBytes(organization, request.AsSpan(24));
        Encoding.ASCII.GetBytes(hub, request.AsSpan(24 + organization.Length));
        return request;
    }

    internal static QuicAdmissionV3Lab Parse(ReadOnlySpan<byte> fixedResponse, ReadOnlySpan<byte> names,
        ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> clientCertificateDer, string organization, string hub,
        long nowUnixSeconds, long? monotonicTimestamp = null)
    {
        if (fixedResponse.Length != FixedResponseSize || nonce.Length != 16 ||
            !fixedResponse[..4].SequenceEqual("KVA3"u8) || fixedResponse[4] != 3 ||
            fixedResponse[5] != 1 || fixedResponse[6] != 0 || fixedResponse[7] != 0 ||
            !CryptographicOperations.FixedTimeEquals(fixedResponse.Slice(8, 16), nonce))
            throw new AuthenticationException("Admission KVP3 invalide");
        int orgLength = fixedResponse[100], hubLength = fixedResponse[101];
        if (orgLength is < 1 or > 64 || hubLength is < 1 or > 64 ||
            names.Length != orgLength + hubLength ||
            !names[..orgLength].SequenceEqual(Encoding.ASCII.GetBytes(organization)) ||
            !names[orgLength..].SequenceEqual(Encoding.ASCII.GetBytes(hub)) ||
            !CryptographicOperations.FixedTimeEquals(fixedResponse.Slice(68, 32),
                SHA256.HashData(clientCertificateDer)))
            throw new AuthenticationException("Périmètre KVP3 incohérent");
        var mac = fixedResponse.Slice(24, 6).ToArray();
        var sessionId = fixedResponse.Slice(52, 16).ToArray();
        var vlan = BinaryPrimitives.ReadUInt16BigEndian(fixedResponse.Slice(30, 2));
        var port = BinaryPrimitives.ReadUInt32BigEndian(fixedResponse.Slice(32, 4));
        var revision = BinaryPrimitives.ReadUInt64BigEndian(fixedResponse.Slice(36, 8));
        var expires = BinaryPrimitives.ReadUInt64BigEndian(fixedResponse.Slice(44, 8));
        if (mac.All(b => b == 0) || (mac[0] & 1) != 0 || sessionId.All(b => b == 0) ||
            vlan is < 1 or > 4094 || port == 0 || revision == 0 ||
            nowUnixSeconds < 0 || nowUnixSeconds > long.MaxValue / 1000 ||
            expires <= (ulong)nowUnixSeconds)
            throw new AuthenticationException("Liaison KVP3 invalide ou expirée");
        if (!Stopwatch.IsHighResolution) throw new AuthenticationException("Horloge monotone KVP3 indisponible");
        return new QuicAdmissionV3Lab(mac, sessionId, vlan, port, revision, expires,
            nowUnixSeconds, monotonicTimestamp ?? Stopwatch.GetTimestamp(), organization, hub);
    }

    internal static async Task<QuicAdmissionV3Lab> AdmitAsync(Stream stream, string organization, string hub,
        ReadOnlyMemory<byte> clientCertificateDer, CancellationToken token)
    {
        byte[] nonce;
        do { nonce = RandomNumberGenerator.GetBytes(16); } while (nonce.All(b => b == 0));
        var request = Request(organization, hub, nonce);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(Deadline);
        await stream.WriteAsync(request, timeout.Token).ConfigureAwait(false);
        var response = new byte[FixedResponseSize];
        await stream.ReadExactlyAsync(response, timeout.Token).ConfigureAwait(false);
        int namesLength = response[100] + response[101];
        if (namesLength is < 2 or > 128) throw new AuthenticationException("Longueur KVP3 invalide");
        var names = new byte[namesLength];
        await stream.ReadExactlyAsync(names, timeout.Token).ConfigureAwait(false);
        // Capture the monotonic counter first: a pause between the two reads
        // must shorten, never extend, the permitted admission lifetime.
        long timestamp = Stopwatch.GetTimestamp();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return Parse(response, names, nonce, clientCertificateDer.Span,
            organization, hub, now, timestamp);
    }

    // One second is reserved for dispatch latency; an IOCTL blocked longer
    // can still start its kernel TTL after this deadline. The caller closes
    // the handle on ambiguity and the server independently enforces expiry.
    internal ulong LeaseTtlNow(ulong maximumTtl) =>
        LeaseTtlFromClock(maximumTtl, static () => DateTimeOffset.UtcNow, static () => Stopwatch.GetTimestamp());

    // Read both clocks only after serializing callers. Reading them before the
    // lock lets a preempted watcher appear to run backwards behind a renewal.
    internal ulong LeaseTtlFromClock(ulong maximumTtl, Func<DateTimeOffset> wallClock, Func<long> monotonicClock)
    {
        ArgumentNullException.ThrowIfNull(wallClock);
        ArgumentNullException.ThrowIfNull(monotonicClock);
        lock (clockLock)
        {
            long timestamp = monotonicClock();
            DateTimeOffset now = wallClock();
            return LeaseTtlLocked(now, maximumTtl, timestamp);
        }
    }

    // Explicit samples are retained for deterministic boundary tests.
    internal ulong LeaseTtlAt(DateTimeOffset now, ulong maximumTtl, long? monotonicTimestamp = null)
    {
        lock (clockLock)
            return LeaseTtlLocked(now, maximumTtl, monotonicTimestamp ?? Stopwatch.GetTimestamp());
    }

    private ulong LeaseTtlLocked(DateTimeOffset now, ulong maximumTtl, long timestamp)
    {
        if (maximumTtl is < SessionLeaseProtocolLab.MinimumTtl or > SessionLeaseProtocolLab.MaximumTtl)
            throw new ArgumentOutOfRangeException(nameof(maximumTtl));
        long nowMilliseconds = now.ToUnixTimeMilliseconds();
        if (clockFailed) throw new AuthenticationException("Admission KVP3 scellée");
        if (nowMilliseconds < 0 || nowMilliseconds < lastWallMilliseconds || timestamp < lastTimestamp)
        {
            clockFailed = true;
            throw new AuthenticationException("Horloge KVP3 reculée ou invalide");
        }
        lastWallMilliseconds = nowMilliseconds; lastTimestamp = timestamp;
        long elapsedMilliseconds = Stopwatch.GetElapsedTime(admissionTimestamp, timestamp).Ticks / TimeSpan.TicksPerMillisecond;
        long monotonicRemaining = admissionRemainingMilliseconds - elapsedMilliseconds;
        long wallRemaining = ExpiresAtUnixSeconds > (ulong)(long.MaxValue / 1000)
            ? long.MaxValue : checked((long)ExpiresAtUnixSeconds * 1000 - nowMilliseconds);
        long remainingMilliseconds = Math.Min(monotonicRemaining, wallRemaining) - 1000;
        if (remainingMilliseconds < 1000)
        {
            clockFailed = true;
            throw new AuthenticationException("Admission KVP3 expirée ou trop proche de l'expiration");
        }
        ulong maxMilliseconds = maximumTtl / 10_000;
        return checked((ulong)Math.Min(remainingMilliseconds, (long)maxMilliseconds) * 10_000);
    }

    internal bool Matches(AuthorizedSessionProfileLab profile, DriverIdentityLab identity) =>
        profile.Matches(identity) &&
        MatchesAccess(profile.Organization, profile.Hub, profile.Port, profile.Vlan, identity.Mac.Span);

    internal bool MatchesAccess(string expectedOrganization, string expectedHub, uint expectedPort,
        ushort expectedVlan, ReadOnlySpan<byte> expectedMac) =>
        expectedOrganization == organization && expectedHub == hub &&
        expectedPort != 0 && expectedPort == Port && expectedVlan == Vlan && expectedMac.SequenceEqual(mac);
}
