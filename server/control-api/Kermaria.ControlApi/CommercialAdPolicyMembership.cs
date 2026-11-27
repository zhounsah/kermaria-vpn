using Kermaria.Configuration;

// Public facade for the policy compiler. The commercial host explicitly links
// CommercialDirectoryAuthenticationApi.cs, which contains the shared core.
public static class CommercialAdPolicyMembership
{
    public static Task<CommercialAdPolicyMembershipCore.Decision> ResolveAsync(string organizationId, string userSid,
        string? groupSid, ConfigurationStore product, string dataRoot, CancellationToken cancellation) =>
        CommercialAdPolicyMembershipCore.ResolveAsync(organizationId, userSid, groupSid, product, dataRoot, cancellation);
}
