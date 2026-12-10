using System.DirectoryServices.Protocols;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;

internal static class AdSearchResponseFixture
{
    private const BindingFlags Internal = BindingFlags.Instance | BindingFlags.NonPublic;
    private const string Domain = "accounts.p3.test";
    private const string Principal = "fixture@" + Domain;
    private const string Sid = "S-1-5-21-11-12-13-1001";

    internal static void Run()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows SID fixture");
        CheckDomainScopedRequests();
        var readUsers = Parser<Func<SearchResponse, string, object[]>>("ReadDirectoryUsers");
        var readPrincipal = Parser<Func<SearchResponse, string, (string Principal, string Sid)?>>("ReadAuthenticatedPrincipal");
        var correct = User(Principal, Sid);
        var otherForest = User("fixture@resources.p3.test", "S-1-5-21-21-22-23-1001");
        var complete = Search(ResultCode.Success, [correct]);
        Check(readPrincipal(complete, Principal) == (Principal, Sid), "exact UPN and binary SID");
        Check(readPrincipal(complete, "another@" + Domain) is null, "wrong UPN refused");
        Check(readPrincipal(Search(ResultCode.Success, [correct, otherForest]), Principal) is null, "ambiguous result refused");
        Check(readPrincipal(Search(ResultCode.Success, [User(Principal, Sid, "514")]), Principal) is null, "disabled account refused");

        var users = JsonSerializer.SerializeToElement(readUsers(Search(ResultCode.Success, [correct, otherForest]), Domain));
        Check(users.GetArrayLength() == 1 && users[0].GetProperty("subjectId").GetString() == Sid,
            "same display name in another forest cannot change the user SID");

        var partial = Search(ResultCode.Success, [correct],
            new Uri("ldap://dc-a.resources.p3.test/DC=resources,DC=p3,DC=test"));
        Check(partial.ResultCode == ResultCode.Success && partial.Entries.Count == 1 && partial.References.Count == 1,
            "LDAP fixture represents a local row with an unchased referral");
        Refuse(() => { _ = readUsers(partial, Domain); }, "partial Web search");
        Refuse(() => { _ = readPrincipal(partial, Principal); }, "partial authentication search");
        var timedOut = Search(ResultCode.TimeLimitExceeded, [correct]);
        Refuse(() => { _ = readUsers(timedOut, Domain); }, "non-success Web search");
        Refuse(() => { _ = readPrincipal(timedOut, Principal); }, "non-success authentication search");
        Console.WriteLine("PASS AD search: exact UPN/SID; foreign suffix, ambiguous/disabled identity, partial and non-success responses refused; no LDAP connection.");
    }

    private static void CheckDomainScopedRequests()
    {
        const string domainBase = "DC=accounts,DC=p3,DC=test";
        var create = Parser<Func<string, string, int, TimeSpan, string[], SearchRequest>>("DomainScopedSearch");
        string[] attributes = ["objectSid", "userPrincipalName", "userAccountControl"];
        foreach (var (searchBase, filter, sizeLimit, seconds) in new[]
        {
            (domainBase, $"(userPrincipalName={Principal})", 2, 5),
            ($"CN=Users,{domainBase}", @"(objectSid=\01\05)", 2, 4),
            (domainBase, "(objectCategory=group)", 32, 5),
        })
        {
            var limit = TimeSpan.FromSeconds(seconds);
            var request = create(searchBase, filter, sizeLimit, limit, attributes);
            Check(request.DistinguishedName == searchBase && Equals(request.Filter, filter) &&
                request.Scope == SearchScope.Subtree && request.SizeLimit == sizeLimit && request.TimeLimit == limit &&
                request.Attributes.Cast<string>().SequenceEqual(attributes), "AD search scope or limits changed");
            Check(request.Controls.Count == 1 && request.Controls[0] is DomainScopeControl
                { IsCritical: true, ServerSide: true }, "AD domain scope must be enforced by the server");
        }
        Console.WriteLine("PASS AD domain scope: critical server control; original base, filter, attributes and limits retained.");
    }

    [SupportedOSPlatform("windows")]
    private static SearchResultEntry User(string upn, string sid, string control = "512")
    {
        var entry = Construct<SearchResultEntry>("CN=Fixture,DC=accounts,DC=p3,DC=test");
        var securityIdentifier = new SecurityIdentifier(sid);
        var binary = new byte[securityIdentifier.BinaryLength];
        securityIdentifier.GetBinaryForm(binary, 0);
        foreach (var attribute in new[] {
            new DirectoryAttribute("objectSid", binary), new DirectoryAttribute("userPrincipalName", upn),
            new DirectoryAttribute("userAccountControl", control), new DirectoryAttribute("displayName", "Fixture")
        })
            Add(entry.Attributes, attribute.Name, attribute);
        return entry;
    }

    private static SearchResponse Search(ResultCode code, SearchResultEntry[] entries, Uri? referral = null)
    {
        var response = Construct<SearchResponse>(null, Array.Empty<DirectoryControl>(), code, null, null);
        foreach (var entry in entries) Add(response.Entries, entry);
        if (referral is not null) Add(response.References, Construct<SearchResultReference>((object)new[] { referral }));
        return response;
    }

    // Only the fixture constructs typed LDAP responses; it never binds or opens a socket.
    private static T Construct<T>(params object?[] args) =>
        (T)Activator.CreateInstance(typeof(T), Internal, null, args, null)!;

    private static void Add(object collection, params object[] values) =>
        collection.GetType().GetMethod("Add", Internal)!.Invoke(collection, values);

    private static T Parser<T>(string name) where T : Delegate =>
        typeof(CommercialDirectoryAuthenticationApi).GetMethod(name, BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<T>();

    private static void Refuse(Action read, string scope)
    {
        try { read(); }
        catch (InvalidDataException e) when (e.Message == "Incomplete directory response") { return; }
        throw new InvalidOperationException(scope + " accepted");
    }

    private static void Check(bool allowed, string scope)
    {
        if (!allowed) throw new InvalidOperationException(scope);
    }
}
