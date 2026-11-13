using System.Globalization;
using System.Security.Claims;
using System.Security.Principal;

internal static class WindowsAdminLogin
{
    // SID canonique d'un groupe Admins du domaine : pas de groupe local ni de SID de compte.
    internal static bool ValidDomainAdminSid(string sid)
    {
        var parts = sid.Split('-');
        return parts.Length == 8 && parts[0] == "S" && parts[1] == "1" && parts[2] == "5" &&
            parts[3] == "21" && parts[7] == "512" &&
            parts.Skip(4).Take(3).All(part => uint.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var value) &&
                value.ToString(CultureInfo.InvariantCulture) == part);
    }

    internal static Principal? Authorize(ClaimsPrincipal principal, string groupSid, string organization)
    {
        if (!OperatingSystem.IsWindows() || principal.Identity is not WindowsIdentity identity)
            return null;
        try {
            return AuthorizeFixtureBoundary(identity.IsAuthenticated, identity.User?.Value, groupSid, organization,
                sid => OperatingSystem.IsWindows() && new WindowsPrincipal(identity).IsInRole(new SecurityIdentifier(sid)));
        } catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or ArgumentException) {
            return null;
        }
    }

    // La fonction d'appartenance est toujours WindowsPrincipal.IsInRole en exécution ;
    // cette frontière permet de tester les décisions avec des identités de fixture.
    internal static Principal? AuthorizeFixtureBoundary(bool authenticated, string? userSid, string groupSid,
        string organization, Func<string, bool> isMember)
    {
        if (!authenticated || userSid is null || !LabSettings.ValidId(userSid) || !ValidDomainAdminSid(groupSid)) return null;
        return isMember(groupSid) ? new Principal(userSid, "admin", organization) : null;
    }
}
