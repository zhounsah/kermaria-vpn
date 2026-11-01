using System.Buffers.Binary;
using System.IO;
using Kermaria.Agent;

// Only the control IOCTLs are simulated; QUIC and its Rust peer are real.
internal sealed class BridgeInteropControlLab(DriverIdentityLab identity) : ISessionControlLab
{
    internal bool Activated { get; private set; }
    internal bool Revoked { get; private set; }
    internal bool Closed { get; private set; }
    public void VerifyCapabilities() { if (Closed) throw new ObjectDisposedException(nameof(BridgeInteropControlLab)); }
    public DriverIdentityLab QueryIdentity(ulong luid) => luid == identity.Luid && !Closed
        ? identity : throw new InvalidDataException("Identité fictive inconnue");
    public DriverIdentityLab BindIdentity(ulong luid) => QueryIdentity(luid);
    public void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl)
    {
        if (Closed || Activated || ttl != SessionLeaseProtocolLab.MaximumTtl)
            throw new InvalidDataException("Bail fictif invalide");
        if (!proposal.BeginActivate(ttl).AsSpan(0, 4).SequenceEqual("KVA1"u8))
            throw new InvalidDataException("Activation fictive invalide");
        var response = new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
        BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), 500);
        proposal.AcceptResponse(response);
        Activated = true;
    }
    public void RenewLease(SessionLeaseProtocolLab proposal, ulong ttl) =>
        throw new IOException("Renouvellement fictif inattendu dans l'essai court");
    public void RevokeLease(SessionLeaseProtocolLab proposal)
    {
        if (!Activated || Closed || !proposal.Revoke().AsSpan(0, 4).SequenceEqual("KVX1"u8))
            throw new InvalidDataException("Révocation fictive invalide");
        Revoked = true;
    }
    public void Dispose() => Closed = true;
}
