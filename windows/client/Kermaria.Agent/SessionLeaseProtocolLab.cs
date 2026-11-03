using System.Buffers.Binary;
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
    private ulong admissionNumber;
    private string? admittedSession;
    private ulong admittedEpoch;
    private ulong admittedDeadline;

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
            state = State.AwaitingRenewal;
            return request;
        }
    }
    // A snapshot is only valid while this exact lease remains active. A query
    // result must be checked again after the synchronous IOCTL returns.
    internal (byte[] Nonce, ulong Deadline) ReadinessSnapshot(DriverIdentityLab identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        lock (sync)
        {
            if (state != State.Active || identity.Luid != luid || identity.Generation != generation ||
                !identity.InstanceId.Span.SequenceEqual(instanceId) || !identity.Mac.Span.SequenceEqual(mac))
                throw new InvalidOperationException("Bail ou identité non actifs pour KVE1");
            return ((byte[])nonce.Clone(), deadline);
        }
    }
    internal void VerifyReadinessSnapshot(DriverIdentityLab identity, ReadOnlySpan<byte> expectedNonce, ulong expectedDeadline)
    {
        lock (sync)
        {
            if (state != State.Active || identity.Luid != luid || identity.Generation != generation ||
                !identity.InstanceId.Span.SequenceEqual(instanceId) || !identity.Mac.Span.SequenceEqual(mac) ||
                expectedDeadline != deadline || !CryptographicOperations.FixedTimeEquals(nonce, expectedNonce))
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
        {
            if (admissionNumber == 0 || admissionNumber != ack.AdmissionNumber ||
                admittedSession != binding.Session || admittedEpoch != candidate.Epoch)
                throw new InvalidDataException("Admission locale non courante");
            VerifyAckContext(identity, binding, candidate, ack, accepting: false);
        }
    }
    private void VerifyAckContext(DriverIdentityLab identity, FrameBridgeBinding binding,
        CandidateEpochLab candidate, ReadinessAckLab ack, bool accepting)
    {
        // A renewal in flight closes data locally. A completed KVR1 keeps the
        // original ACK number and tuple while the kernel extends the same owner.
        if (state != State.Active || identity.Luid != luid || identity.Generation != generation ||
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
            { state = State.Revoked; throw new InvalidDataException("Réponse de bail invalide"); }
            var next = BinaryPrimitives.ReadUInt64LittleEndian(response[8..]);
            if (next == 0 || (state == State.AwaitingRenewal && next <= deadline))
            { state = State.Revoked; throw new InvalidDataException("Échéance de bail invalide"); }
            deadline = next; state = State.Active;
        }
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
            return request;
        }
    }
    public void Dispose()
    {
        lock (sync)
        {
            if (state == State.Disposed) return;
            state = State.Disposed; deadline = 0;
            CryptographicOperations.ZeroMemory(nonce);
        }
    }
}
