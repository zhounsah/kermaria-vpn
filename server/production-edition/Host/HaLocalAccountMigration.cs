using Kermaria.Configuration;
using Kermaria.TcpIngress;

namespace Kermaria.ServerProduction;

internal sealed record HaLocalAccountMigrationReview(string ClusterId, ulong Generation, ulong Epoch,
    string Holder, string Peer, LocalAccountMigrationPlan Plan);

internal static class HaLocalAccountMigration
{
    private const HaExclusiveRole Role = HaExclusiveRole.Configuration;

    internal static HaLocalAccountMigrationReview Review(HaRoleAuthority authority, ConfigurationStore store)
    {
        var holder = authority.Read(Role);
        RequireLocalHolder(holder);
        var plan = store.ReviewStandaloneLocalAccounts();
        if (authority.Read(Role) != holder)
            throw new InvalidOperationException("Configuration role changed during migration review.");
        return Scope(holder, plan);
    }

    internal static async Task<LocalAccountMigrationResult> ApplyAsync(HaRoleAuthority authority,
        RemoteRoleEvidenceClient peer, ConfigurationStore store, HaLocalAccountMigrationReview review,
        string actor, string reason, Func<bool> listenerCurrent, CancellationToken stop)
    {
        var holder = authority.Read(Role);
        RequireLocalHolder(holder);
        if (review.Plan is null || Scope(holder, review.Plan) != review || !listenerCurrent())
            throw new InvalidOperationException("The reviewed configuration role is unverified.");
        stop.ThrowIfCancellationRequested();
        if (holder.Phase == HaLocalRolePhase.Held &&
            store.CompleteStandaloneLocalAccountArchive(authority, holder, review.Plan) is { } completed)
            return completed;

        if (store.ReviewStandaloneLocalAccounts() != review.Plan)
            throw new InvalidOperationException("The reviewed account state changed.");
        using var permit = await HaRolePeerExchange.AcquireConfigurationAsync(authority, peer,
            review.Plan.ConfigurationSha256, stop).ConfigureAwait(false);
        stop.ThrowIfCancellationRequested();
        if (Scope(permit.State, review.Plan) != review || !listenerCurrent())
            throw new InvalidOperationException("The configuration role changed during migration.");
        return store.ImportStandaloneLocalAccounts(permit, review.Plan, actor, reason);
    }

    private static void RequireLocalHolder(HaRoleState holder)
    {
        if (holder.Role != Role || holder.Holder != holder.LocalNode ||
            holder.Phase is not (HaLocalRolePhase.Initial or HaLocalRolePhase.Held))
            throw new ConfigurationAuthorityUnavailableException("A locally designated configuration holder is required.");
    }

    private static HaLocalAccountMigrationReview Scope(HaRoleState holder, LocalAccountMigrationPlan plan) =>
        new(holder.ClusterId, holder.Generation, holder.Epoch, holder.LocalNode, holder.PeerNode, plan);
}
