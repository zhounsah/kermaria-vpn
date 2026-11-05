using System.Security.Cryptography;

namespace Kermaria.Agent;

// Retry only transient failures. Authentication, policy and uncertain cleanup require
// an explicit new decision; a timer must never bypass those failures.
internal enum ReconnectFailure { Offline, TransportUnavailable, IdentityRejected, PolicyRejected, CleanupUnconfirmed }

internal sealed class ReconnectBackoff
{
    private readonly int initialMilliseconds;
    private readonly int maximumMilliseconds;
    private readonly Func<int, int> randomBelow;
    private int failures;
    private bool blocked;

    internal ReconnectBackoff(int initialMilliseconds = 1000, int maximumMilliseconds = 60000,
        Func<int, int>? randomBelow = null)
    {
        if (initialMilliseconds < 2 || maximumMilliseconds < initialMilliseconds || maximumMilliseconds > 3600000)
            throw new ArgumentOutOfRangeException(nameof(initialMilliseconds));
        this.initialMilliseconds = initialMilliseconds;
        this.maximumMilliseconds = maximumMilliseconds;
        this.randomBelow = randomBelow ?? RandomNumberGenerator.GetInt32;
    }

    // Equal jitter gives a nonzero lower bound and a capped exponential upper bound.
    // The object is owned by one supervisor and is not thread-safe.
    internal TimeSpan? Next(ReconnectFailure failure)
    {
        if (blocked) return null;
        if (failure is not (ReconnectFailure.Offline or ReconnectFailure.TransportUnavailable))
        {
            blocked = true;
            return null;
        }
        long ceiling = initialMilliseconds;
        for (int i = 0; i < failures && ceiling < maximumMilliseconds; i++)
            ceiling = Math.Min((long)maximumMilliseconds, ceiling * 2);
        if (failures < 31) failures++;
        int lower = (int)(ceiling / 2);
        int range = (int)ceiling - lower + 1;
        int sample = randomBelow(range);
        if (sample < 0 || sample >= range) throw new InvalidOperationException("Échantillon de temporisation invalide");
        return TimeSpan.FromMilliseconds(lower + sample);
    }

    // The caller must invoke this only after observing the existing controller's
    // verified Connected state, never when an IPC command is merely accepted.
    internal void ResetAfterVerifiedConnected() { if (!blocked) failures = 0; }
}

