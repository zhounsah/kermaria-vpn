using System.Security.Cryptography;

// A point-in-time preflight only. It is not a publication authorization or delivery token.
internal static class UpdatePublicationPreflight
{
    internal static void Check(LabState state, UpdateRollout plan, SignedUpdateCatalog signedPolicy, ECDsa policyKey, DateTimeOffset now)
    {
        if (plan is null || plan.Organization is null || !LabSettings.ValidId(plan.Organization) || plan.Clients is null ||
            plan.Clients.Length is < 1 or > 1024 || plan.Clients.Any(c => !LabSettings.ValidId(c ?? "")) ||
            plan.Clients.Distinct(StringComparer.Ordinal).Count() != plan.Clients.Length)
            throw new InvalidDataException("Cibles de publication invalides.");
        var policy = UpdateMachinePolicyContract.Verify(signedPolicy, policyKey, plan.Organization, now);
        var enrollments = state.UpdateEnrollments.Read(plan.Organization);
        CheckTargets(plan, enrollments, policy, now);
    }

    internal static void CheckTargets(UpdateRollout plan, UpdateEnrollmentEntry[] enrollments, UpdateMachinePolicy policy, DateTimeOffset now)
    {
        if (plan is null || plan.Organization is null || policy is null || plan.Organization != policy.Organization ||
            plan.Clients is null || plan.Clients.Length is < 1 or > 1024 || plan.Clients.Any(c => !LabSettings.ValidId(c ?? "")) ||
            plan.Clients.Distinct(StringComparer.Ordinal).Count() != plan.Clients.Length)
            throw new InvalidDataException("Cibles de publication invalides.");
        foreach (var client in plan.Clients)
        {
            var matches = enrollments.Where(e => e.ClientId == client && e.State == "approved").ToArray();
            if (matches.Length != 1 || matches[0].NotAfter <= now || matches[0].CertificateSha256 is not { Length: 64 } cert ||
                cert.Any(c => c is not (>= '0' and <= '9') and not (>= 'a' and <= 'f')) ||
                enrollments.Count(e => e.CertificateSha256 == cert && e.State == "approved") != 1 ||
                !policy.Clients.Any(grant => grant.ClientId == client && grant.CertificateSha256 == cert))
                throw new InvalidDataException("Cible non enrôlée ou non autorisée.");
        }
    }
}
