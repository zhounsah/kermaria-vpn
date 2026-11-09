using System.DirectoryServices;
using System.Security.Principal;
using System.Runtime.Versioning;
using System.Text;

// The configured SIDs identify AD objects; LDAP always uses the service's Windows credentials.
internal static class WindowsComputerGroupAuthorization
{
    internal static void RequireAuthorization(string? groupSid, string? computerSid, Func<string,string,bool> authorize)
    {
        if (groupSid is null) return;
        try {
            if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(computerSid) || string.IsNullOrWhiteSpace(groupSid))
                throw new MachineAuthorizationDeniedException();
            var computer = new SecurityIdentifier(computerSid);
            var group = new SecurityIdentifier(groupSid);
            // Domain account SIDs are S-1-5-21-<three domain components>-<RID>.
            if (computer.AccountDomainSid is null || group.AccountDomainSid is null ||
                computer.Value.Split('-').Length != 8 || group.Value.Split('-').Length != 8 ||
                !computer.AccountDomainSid.Equals(group.AccountDomainSid) || !authorize(computer.Value,group.Value))
                throw new MachineAuthorizationDeniedException();
        } catch (MachineAuthorizationDeniedException) { throw; }
        catch (Exception) { throw new MachineAuthorizationDeniedException(); }
    }

    internal static bool IsAuthorized(string computerSid, string groupSid)
    {
        if (!OperatingSystem.IsWindows()) return false;
        const AuthenticationTypes authentication = AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;
        using var discovery = new DirectoryEntry("LDAP://RootDSE", null, null, authentication);
        if(discovery.Properties["defaultNamingContext"].Value is not string domain || string.IsNullOrWhiteSpace(domain)) return false;
        using var root = new DirectoryEntry("LDAP://"+domain, null, null, authentication);
        using var groups = NewSearch(root, $"(&(objectCategory=group)(objectSid={EscapeSid(groupSid)})(groupType:1.2.840.113556.1.4.803:=2147483648))", "distinguishedName");
        using var groupResults = groups.FindAll();
        if (groupResults.Count != 1 || groupResults[0].Properties["distinguishedName"].Count != 1 ||
            groupResults[0].Properties["distinguishedName"][0] is not string dn || dn.Length == 0) return false;
        using var computers = NewSearch(root, $"(&(objectCategory=computer)(objectSid={EscapeSid(computerSid)})(!(userAccountControl:1.2.840.113556.1.4.803:=2))(memberOf:1.2.840.113556.1.4.1941:={EscapeFilter(dn)}))", "distinguishedName");
        using var computerResults = computers.FindAll();
        return computerResults.Count == 1;
    }

    [SupportedOSPlatform("windows")]
    private static DirectorySearcher NewSearch(DirectoryEntry root, string filter, string property) => new(root, filter, [property], SearchScope.Subtree) {
        SizeLimit = 2, ServerTimeLimit = TimeSpan.FromSeconds(5), ClientTimeout = TimeSpan.FromSeconds(5), CacheResults = false,
        ReferralChasing = ReferralChasingOption.None
    };
    [SupportedOSPlatform("windows")]
    private static string EscapeSid(string value)
    {
        var sid = new SecurityIdentifier(value);
        byte[] bytes = new byte[sid.BinaryLength]; sid.GetBinaryForm(bytes,0);
        return EscapeBytes(bytes);
    }
    // Preserve Unicode DN characters: AD's in-chain rule expects a DN, not an all-octet assertion.
    private static string EscapeFilter(string value) => value.Replace("\\","\\5c",StringComparison.Ordinal)
        .Replace("*","\\2a",StringComparison.Ordinal).Replace("(","\\28",StringComparison.Ordinal)
        .Replace(")","\\29",StringComparison.Ordinal).Replace("\0","\\00",StringComparison.Ordinal);
    private static string EscapeBytes(byte[] bytes) => string.Concat(bytes.Select(b => $"\\{b:X2}"));
}
