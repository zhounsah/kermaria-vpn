namespace Kermaria.Sstp;

internal sealed partial class SstpDialLifecycle
{
    private readonly TaskCompletionSource<SstpLifecycleResult> completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private DialProjection qualifiedProjection;
    private CancellationTokenRegistration lifetimeCancellation;
    private int callerCancelled;
    private Task? supervision;

    // A candidate is a point-in-time observation. Await this for the terminal outcome,
    // including persistent quarantine; it is never a product connection signal.
    internal Task<SstpLifecycleResult> Completion => completion.Task;

    private void CancelLifetime()
    {
        Interlocked.Exchange(ref callerCancelled, 1);
        stop.Cancel();
    }

    private async Task SuperviseAsync()
    {
        try
        {
            while (true)
            {
                await Task.Delay(timing.SupervisionInterval, clock, stop.Token);
                if ((await RevalidateAsync()).Phase != SstpLifecyclePhase.QualifiedCandidate) return;
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            await StopAsync();
        }
        catch (Exception)
        {
            // Timer/provider errors are not permission to leave the owned attempt running.
            await serial.WaitAsync(CancellationToken.None);
            try
            {
                if (result.Phase == SstpLifecyclePhase.QualifiedCandidate)
                    await TeardownAsync(SstpLifecycleReason.NativeFailure);
            }
            finally { serial.Release(); }
        }
    }

    // Uses the SAME serializer as Connect/Stop: no status, projection or evidence read
    // can race a hangup or release. There is no public adapter injection or native permit.
    internal async Task<SstpLifecycleResult> RevalidateAsync()
    {
        await serial.WaitAsync(CancellationToken.None);
        try
        {
            if (result.Phase != SstpLifecyclePhase.QualifiedCandidate) return result;
            try
            {
                if (lease is null || approved is null || handle == 0 || !exclusive)
                    return Quarantine(SstpLifecycleReason.OwnershipUncertain);
                if (stop.IsCancellationRequested) return await TeardownAsync(SstpLifecycleReason.Cancelled);
                if (!lease.IsCurrent || !lease.OwnsExclusiveConnection || !approved.Matches(lease))
                    return await TeardownAsync(SstpLifecycleReason.AuthorityRejected);
                uint callback = CallbackError;
                if (callback != 0) return await TeardownAsync(SstpLifecycleReason.NativeFailure, callback);
                long since = clock.GetTimestamp();
                var status = native.Status(handle);
                if (status.Error != 0 || status.ConnectionError != 0 || status.State != Connected)
                    return await TeardownAsync(SstpLifecycleReason.NativeFailure,
                        status.Error != 0 ? status.Error : status.ConnectionError);
                var projection = native.Projection(handle);
                if (projection != qualifiedProjection)
                    return await TeardownAsync(SstpLifecycleReason.EvidenceRejected);
                var sample = evidence.Observe(lease, handle, projection);
                var after = native.Status(handle);
                var projectionAfter = native.Projection(handle);
                if (stop.IsCancellationRequested) return await TeardownAsync(SstpLifecycleReason.Cancelled);
                if (clock.GetElapsedTime(since) >= timing.ConnectTimeout)
                    return await TeardownAsync(SstpLifecycleReason.Deadline);
                if (!Matches(approved, handle, projection, sample) || after != status || projectionAfter != projection ||
                    CallbackError != 0 || !lease.IsCurrent || !lease.OwnsExclusiveConnection || !approved.Matches(lease))
                    return await TeardownAsync(SstpLifecycleReason.EvidenceRejected);
                return result;
            }
            catch (Exception)
            {
                // Do not expose exception text or attempt cleanup of an unowned handle.
                return await TeardownAsync(SstpLifecycleReason.NativeFailure);
            }
        }
        finally { serial.Release(); }
    }
}
