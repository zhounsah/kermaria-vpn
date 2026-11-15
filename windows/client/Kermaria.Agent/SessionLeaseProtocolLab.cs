using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;

namespace Kermaria.Agent;

// LAB_ONLY codec and local sequencing only. No IOCTL codes, device calls,
// activation or proof of server admission exists here. The caller must create
// a proposal only after a trusted profile, KVI2/BIND and QUIC double admission.
// A server disconnection or ambiguous IOCTL result must discard the handle;
// the kernel must check its own clock and perform actual revocation/drain.
internal sealed class SessionLeaseProtocolLab : IDisposable
{
    internal const ulong MinimumTtl = 10_000_000; // 100 ns units, one second
    internal const ulong MaximumTtl = 300_000_000; // thirty seconds
    private enum State { Ready, AwaitingActivation, Active, AwaitingRenewal, Revoked, Disposed }
    private readonly object sync = new();
    private readonly byte[] instanceId, mac, organization, nonce;
    private readonly ulong luid, generation;
    private readonly string organizationId, hubId;
    private State state;
    private ulong deadline;
    // Le noyau date son bail en temps d'interruption noyau : cette valeur est
    // opaque pour l'appelant, qui ne peut pas la comparer a sa propre horloge.
    // Le TTL demande et l'instant monotone de la demande sont donc conserves
    // pour qu'il puisse estimer, en temps local, l'echeance obtenue. L'instant
    // est preleve AVANT l'IOCTL : le « maintenant » du noyau lui est posterieur,
    // donc l'estimation minore toujours l'echeance reelle.
    private ulong grantedTtl, pendingTtl;
    private long grantedStamp, pendingStamp;
    private ulong admissionNumber;
    private string? admittedSession;
    private ulong admittedEpoch;
    private ulong admittedDeadline;
    private TaskCompletionSource? renewalSettled;

    private SessionLeaseProtocolLab(AuthorizedSessionProfileLab profile, DriverIdentityLab identity)
    {
        if (!profile.Matches(identity)) throw new InvalidDataException("Identité du bail incohérente");
        luid = identity.Luid; generation = identity.Generation;
        instanceId = identity.InstanceId.ToArray(); mac = identity.Mac.ToArray();
        organization = OrganizationTagLab.ForId(profile.Organization);
        organizationId = profile.Organization; hubId = profile.Hub;
        do { nonce = RandomNumberGenerator.GetBytes(16); } while (nonce.All(b => b == 0));
    }
    internal static SessionLeaseProtocolLab PrepareAfterAdmission(AuthorizedSessionProfileLab profile, DriverIdentityLab identity)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(identity);
        return new(profile, identity);
    }
    private static void ValidateTtl(ulong ttl)
    { if (ttl is < MinimumTtl or > MaximumTtl) throw new ArgumentOutOfRangeException(nameof(ttl)); }
    private static void Header(Span<byte> output, ReadOnlySpan<byte> magic)
    { magic.CopyTo(output); output[4] = 1; }

    internal byte[] BeginActivate(ulong ttl)
    {
        ValidateTtl(ttl);
        lock (sync)
        {
            if (state != State.Ready) throw new InvalidOperationException("Bail déjà engagé");
            var request = new byte[88]; Header(request, "KVA1"u8);
            BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(8), luid);
            BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(16), generation);
            instanceId.CopyTo(request, 24); mac.CopyTo(request, 40);
            organization.CopyTo(request, 48); nonce.CopyTo(request, 64);
            BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(80), ttl);
            pendingTtl = ttl; pendingStamp = Stopwatch.GetTimestamp();
            state = State.AwaitingActivation;
            return request;
        }
    }
    internal byte[] BeginRenew(ulong ttl)
    {
        ValidateTtl(ttl);
        lock (sync)
        {
            if (state != State.Active) throw new InvalidOperationException("Bail non renouvelable");
            var request = new byte[40]; Header(request, "KVR1"u8);
            nonce.CopyTo(request, 8);
            BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(24), deadline);
            BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(32), ttl);
            pendingTtl = ttl; pendingStamp = Stopwatch.GetTimestamp();
            renewalSettled = new(TaskCreationOptions.RunContinuationsAsynchronously);
            state = State.AwaitingRenewal;
            return request;
        }
    }
    // KPH1 may keep observing the prior owner during KVR1. Queries, commits
    // and data checks still require Active. The kernel validates its own lease.
    internal (byte[] Nonce, ulong Deadline) ReadinessSnapshot(DriverIdentityLab identity, bool presence = false)
    {
        ArgumentNullException.ThrowIfNull(identity);
        lock (sync)
        {
            if (state != State.Active && !(presence && state == State.AwaitingRenewal) ||
                identity.Luid != luid || identity.Generation != generation ||
                !identity.InstanceId.Span.SequenceEqual(instanceId) || !identity.Mac.Span.SequenceEqual(mac))
                throw new InvalidOperationException("Bail ou identité non actifs pour KVE1");
            return ((byte[])nonce.Clone(), deadline);
        }
    }
    internal void VerifyReadinessSnapshot(DriverIdentityLab identity, ReadOnlySpan<byte> expectedNonce,
        ulong expectedDeadline, bool presence = false)
    {
        lock (sync)
        {
            if (state != State.Active && !(presence && state == State.AwaitingRenewal) ||
                identity.Luid != luid || identity.Generation != generation ||
                !identity.InstanceId.Span.SequenceEqual(instanceId) || !identity.Mac.Span.SequenceEqual(mac) ||
                (presence ? expectedDeadline > deadline : expectedDeadline != deadline) ||
                !CryptographicOperations.FixedTimeEquals(nonce, expectedNonce))
                throw new InvalidOperationException("Instantané du bail périmé");
        }
    }
    internal void AcceptReadinessAck(DriverIdentityLab identity, FrameBridgeBinding binding,
        CandidateEpochLab candidate, ReadinessAckLab ack)
    {
        lock (sync)
        {
            VerifyAckContext(identity, binding, candidate, ack, accepting: true);
            if (admissionNumber != 0 && (admissionNumber != ack.AdmissionNumber ||
                admittedSession != binding.Session || admittedEpoch != candidate.Epoch))
                throw new InvalidDataException("Nouvelle admission sur un bail déjà attribué");
            admissionNumber = ack.AdmissionNumber; admittedSession = binding.Session;
            admittedEpoch = candidate.Epoch; admittedDeadline = deadline;
        }
    }
    internal void VerifyReadinessAdmission(DriverIdentityLab identity, FrameBridgeBinding binding,
        CandidateEpochLab candidate, ReadinessAckLab ack)
    {
        lock (sync)
            VerifyReadinessAdmissionLocked(identity, binding, candidate, ack, presence: false);
    }
    internal void VerifyReadinessPresence(DriverIdentityLab identity, FrameBridgeBinding binding,
        CandidateEpochLab candidate, ReadinessAckLab ack)
    {
        lock (sync)
            VerifyReadinessAdmissionLocked(identity, binding, candidate, ack, presence: true);
    }
    internal async ValueTask VerifyReadinessAdmissionWhenReadyAsync(DriverIdentityLab identity,
        FrameBridgeBinding binding, CandidateEpochLab candidate, ReadinessAckLab ack, CancellationToken token)
    {
        while (true)
        {
            Task? pending;
            lock (sync)
            {
                pending = state == State.AwaitingRenewal ? renewalSettled?.Task : null;
                if (pending is null)
                {
                    VerifyReadinessAdmissionLocked(identity, binding, candidate, ack, presence: false);
                    return;
                }
            }
            await pending.WaitAsync(token).ConfigureAwait(false);
        }
    }
    private void VerifyReadinessAdmissionLocked(DriverIdentityLab identity, FrameBridgeBinding binding,
        CandidateEpochLab candidate, ReadinessAckLab ack, bool presence)
    {
        if (admissionNumber == 0 || admissionNumber != ack.AdmissionNumber ||
            admittedSession != binding.Session || admittedEpoch != candidate.Epoch)
            throw new InvalidDataException("Admission locale non courante");
        VerifyAckContext(identity, binding, candidate, ack, accepting: false, presence);
    }
    private void VerifyAckContext(DriverIdentityLab identity, FrameBridgeBinding binding,
        CandidateEpochLab candidate, ReadinessAckLab ack, bool accepting, bool presence = false)
    {
        // A renewal in flight closes data locally. A completed KVR1 keeps the
        // original ACK number and tuple while the kernel extends the same owner.
        if (state != State.Active && !(presence && state == State.AwaitingRenewal) ||
            identity.Luid != luid || identity.Generation != generation ||
            !identity.InstanceId.Span.SequenceEqual(instanceId) || !identity.Mac.Span.SequenceEqual(mac) ||
            !binding.Valid || binding.Instance != Convert.ToHexString(instanceId) || binding.Generation != generation ||
            binding.Organization != organizationId || binding.Hub != hubId ||
            binding.Session.Length != 32 || !binding.Session.All(Uri.IsHexDigit) ||
            candidate.Generation != generation ||
            (accepting ? candidate.Deadline != deadline :
                candidate.Deadline != admittedDeadline || deadline < admittedDeadline))
            throw new InvalidOperationException("Bail, génération ou ACK de readiness non courants");
        ack.Verify(new(luid, generation, candidate.Epoch, nonce, Convert.FromHexString(binding.Session)),
            accepting ? deadline : admittedDeadline, admissionNumber);
    }
    // A response only records a candidate deadline; it is not evidence that
    // NDIS is running, that QUIC remains open, or that any data can pass.
    internal void AcceptResponse(ReadOnlySpan<byte> response)
    {
        lock (sync)
        {
            if (state is not (State.AwaitingActivation or State.AwaitingRenewal))
                throw new InvalidOperationException("Réponse de bail inattendue");
            if (response.Length != 16 || !response[..4].SequenceEqual("KVR0"u8) ||
                response[4] != 1 || response[5] != 0 || response[6] != 0 || response[7] != 0)
            { state = State.Revoked; renewalSettled?.TrySetResult(); renewalSettled = null;
              throw new InvalidDataException("Réponse de bail invalide"); }
            var next = BinaryPrimitives.ReadUInt64LittleEndian(response[8..]);
            if (next == 0 || (state == State.AwaitingRenewal && next <= deadline))
            { state = State.Revoked; renewalSettled?.TrySetResult(); renewalSettled = null;
              throw new InvalidDataException("Échéance de bail invalide"); }
            deadline = next; state = State.Active;
            grantedTtl = pendingTtl; grantedStamp = pendingStamp;
            renewalSettled?.TrySetResult(); renewalSettled = null;
        }
    }
    // Estimation locale et minorante du bail en cours, destinee a la seule
    // decision « ce renouvellement peut-il allonger l'echeance ? ». Elle ne
    // remplace jamais le controle d'horloge du noyau, qui reste l'autorite.
    // Le nonce, unique secret de KVR1/KVX1, n'est pas expose ici.
    internal (ulong Ttl, long Stamp, ulong Deadline) GrantedLease
    {
        get { lock (sync) return (grantedTtl, grantedStamp, deadline); }
    }
    // Terminal and repeatable on the same in-memory proposal. The kernel
    // must still implement idempotence, replay protection and resource drain.
    internal byte[] Revoke()
    {
        lock (sync)
        {
            if (state == State.Disposed) throw new ObjectDisposedException(nameof(SessionLeaseProtocolLab));
            var request = new byte[24]; Header(request, "KVX1"u8); nonce.CopyTo(request, 8);
            state = State.Revoked; deadline = 0;
            renewalSettled?.TrySetResult(); renewalSettled = null;
            return request;
        }
    }
    public void Dispose()
    {
        lock (sync)
        {
            if (state == State.Disposed) return;
            state = State.Disposed; deadline = 0;
            renewalSettled?.TrySetResult(); renewalSettled = null;
            CryptographicOperations.ZeroMemory(nonce);
        }
    }
}
