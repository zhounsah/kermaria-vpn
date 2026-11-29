using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Kermaria.NativeGateway.Transport.Ppp;

/// <summary>PPP authentication and IPv4 configuration for one broker-issued lease.</summary>
/// <remarks>The caller must bind the lease to an authenticated IPsec association and complete LCP before starting.</remarks>
public sealed class PppLeaseNegotiation : IDisposable
{
    private enum Phase { Initial, ChallengeIssued, Authenticated, Closed }

    private readonly object gate = new();
    private readonly TimeProvider time;
    private DateTimeOffset expiresAt;
    private readonly PppIpv4Negotiator ipv4;
    private readonly byte[] expectedIdentity;
    private char[]? password;
    private byte[]? challenge;
    private byte challengeIdentifier;
    private byte? localRequestIdentifier;
    private Phase phase;
    private bool peerAcknowledged;
    private bool localAcknowledged;

    public PppLeaseNegotiation(Guid leaseId, DateTimeOffset expiresAt, PppIpv4Negotiator ipv4,
        ReadOnlySpan<byte> expectedIdentity, ReadOnlySpan<char> ephemeralPassword, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(ipv4);
        this.time = time ?? TimeProvider.System;
        if (leaseId == Guid.Empty || expiresAt <= this.time.GetUtcNow())
            throw new ArgumentException("A live PPP lease is required.");
        if (expectedIdentity.Length is < 1 or > MsChapV2.MaxNameBytes ||
            ephemeralPassword.Length is < 1 or > MsChapV2.MaxPasswordChars)
            throw new ArgumentException("Invalid PPP identity or ephemeral credential.");
        LeaseId = leaseId;
        this.expiresAt = expiresAt;
        this.ipv4 = ipv4;
        this.expectedIdentity = expectedIdentity.ToArray();
        password = ephemeralPassword.ToArray();
    }

    public Guid LeaseId { get; }

    public bool Ipv4Negotiated
    {
        get
        {
            lock (gate)
                return IsLive() && phase == Phase.Authenticated && peerAcknowledged && localAcknowledged;
        }
    }

    public byte[] StartChallenge(byte identifier, ReadOnlySpan<byte> serverName)
    {
        lock (gate)
        {
            if (!IsLive() || phase != Phase.Initial)
                throw new InvalidOperationException("PPP challenge is unavailable for this lease.");
            var packet = MsChapV2.CreateChallenge(identifier, serverName, out var freshChallenge);
            challenge = freshChallenge;
            challengeIdentifier = identifier;
            phase = Phase.ChallengeIssued;
            return packet;
        }
    }

    public bool TryAuthenticate(ReadOnlySpan<byte> response, out byte[] success)
    {
        lock (gate)
        {
            success = [];
            if (!IsLive() || phase != Phase.ChallengeIssued) return false;
            bool accepted = false;
            try
            {
                accepted = MsChapV2.TryVerify(response, challengeIdentifier, challenge!,
                    expectedIdentity, password!, out success);
                return accepted;
            }
            finally
            {
                // A challenge is consumed by the first attempt, even when
                // the response is invalid or the Windows provider fails.
                ClearCredentials();
                phase = accepted ? Phase.Authenticated : Phase.Closed;
            }
        }
    }

    public byte[]? RequestLocalIpv4(byte identifier)
    {
        lock (gate)
        {
            if (!IsLive() || phase != Phase.Authenticated) return null;
            localRequestIdentifier = identifier;
            localAcknowledged = false;
            return ipv4.RequestLocalAddress(identifier);
        }
    }

    public bool AcceptLocalIpv4Ack(ReadOnlySpan<byte> packet)
    {
        lock (gate)
        {
            if (!IsLive() || phase != Phase.Authenticated || localRequestIdentifier is not byte identifier)
                return false;
            localAcknowledged = ipv4.AcknowledgesLocalAddress(packet, identifier);
            if (localAcknowledged) localRequestIdentifier = null;
            return localAcknowledged;
        }
    }

    public PppIpcpReply? RespondToPeerIpv4(ReadOnlySpan<byte> packet)
    {
        lock (gate)
        {
            if (!IsLive() || phase != Phase.Authenticated) return null;
            var reply = ipv4.RespondToPeer(packet);
            peerAcknowledged = reply?.PeerAddressConfirmed == true;
            return reply;
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            ClearCredentials();
            phase = Phase.Closed;
        }
    }

    internal void UpdateDeadline(DateTimeOffset deadline)
    {
        lock (gate)
        {
            if (!IsLive() || phase != Phase.Authenticated || deadline <= time.GetUtcNow())
                throw new UnauthorizedAccessException("A closed or expired PPP lease cannot be renewed.");
            expiresAt = deadline;
        }
    }

    private bool IsLive()
    {
        if (phase == Phase.Closed) return false;
        if (time.GetUtcNow() < expiresAt) return true;
        ClearCredentials();
        phase = Phase.Closed;
        return false;
    }

    private void ClearCredentials()
    {
        if (password is not null)
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password.AsSpan()));
            password = null;
        }
        if (challenge is not null)
        {
            CryptographicOperations.ZeroMemory(challenge);
            challenge = null;
        }
    }
}
