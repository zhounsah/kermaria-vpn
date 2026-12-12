using System.Diagnostics;
using System.DirectoryServices.Protocols;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

// Account and global reservations are decided together under a single gate.
internal sealed class DirectoryBrokerAttemptBudget(TimeProvider? clock = null)
{
    private readonly object gate = new();
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly Dictionary<string, long> presented = new();
    private readonly Queue<long> entries = new();
    private readonly Dictionary<string, long> last = new();
    private readonly Queue<long> global = new();

    internal static string PresentedKey(string organization, string? hub, string username)
    {
        bool local = username.StartsWith("local\\", StringComparison.Ordinal);
        string identity = local ? username[6..] : username;
        string scope = organization + "\0" + (local ? "local\0" + hub : "directory") + "\0" + identity.ToUpperInvariant();
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(scope)));
    }

    internal bool TryEnterScoped(ProductConfiguration configuration, string organization, string? hub, string username)
    {
        bool local = username.StartsWith("local\\", StringComparison.Ordinal);
        if (!configuration.Organizations.Any(item => item.Id == organization) ||
            (local || hub is not null) && !configuration.Hubs.Any(item => item.Id == hub && item.OrganizationId == organization))
            return false;
        return TryEnter(PresentedKey(organization, hub, username));
    }

    // At most the historic 60 storage preparations/minute, including those
    // later refused. Repetitions of a presented identity are rejected first,
    // so they cannot consume everybody else's preparation budget.
    internal bool TryEnter(string presentedKey)
    {
        lock (gate)
        {
            long now = time.GetTimestamp();
            while (entries.TryPeek(out var at) && time.GetElapsedTime(at, now) > TimeSpan.FromMinutes(1)) entries.Dequeue();
            if (presented.TryGetValue(presentedKey, out var previous) && time.GetElapsedTime(previous, now) < TimeSpan.FromSeconds(3)) return false;
            if (entries.Count >= 60) return false;
            if (presented.Count >= 4096)
            {
                foreach (var entry in presented.Where(e => time.GetElapsedTime(e.Value, now) > TimeSpan.FromMinutes(10)).ToArray()) presented.Remove(entry.Key);
                if (presented.Count >= 4096) return false;
            }
            entries.Enqueue(now);
            presented[presentedKey] = now;
            return true;
        }
    }
    internal bool TryReserve(string key)
    {
        lock (gate)
        {
            long now = time.GetTimestamp();
            while (global.TryPeek(out var at) && time.GetElapsedTime(at, now) > TimeSpan.FromMinutes(1)) global.Dequeue();
            if (global.Count >= 60) return false;
            if (last.TryGetValue(key, out var previous) && time.GetElapsedTime(previous, now) < TimeSpan.FromSeconds(3)) return false;
            if (last.Count >= 4096)
            {
                foreach (var entry in last.Where(e => time.GetElapsedTime(e.Value, now) > TimeSpan.FromMinutes(10)).ToArray()) last.Remove(entry.Key);
                if (last.Count >= 4096) return false;
            }
            global.Enqueue(now);
            last[key] = now;
            return true;
        }
    }
}

public static class CommercialDirectoryAuthenticationApi
{
    static readonly SemaphoreSlim Permits=new(8,8);
    static readonly DirectoryBrokerAttemptBudget AttemptBudget=new();
    static readonly object BrokerLogGate = new();
    static long BrokerLogWindow = Stopwatch.GetTimestamp();
    static int BrokerLogCount;
    static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true};

    public static void Map(WebApplication app,ConfigurationStore product,string dataRoot,Func<string> actor)
    {
        var store=new DirectoryAuthenticationStore(dataRoot);
        app.MapGet("/api/v1/directory-authentication/{org}",(string org)=>
            product.Read().Organizations.Any(o=>o.Id==org)?Results.Json(store.Read(org)):Results.NotFound());
        app.MapGet("/api/v1/directory-authentication/{org}/users",async(string org,string? query,HttpContext context)=>{
            if(!product.Read().Organizations.Any(o=>o.Id==org))return Results.NotFound();
            if(string.IsNullOrWhiteSpace(query)||query.Length is <2 or >128||query.Any(char.IsControl))return Results.BadRequest(new{error="bounded_directory_query_required"});
            var configured=store.Read(org);
            if(!configured.Enabled||!OperatingSystem.IsWindows())return Results.Json(new{available=false,reason="directory_unconfigured"},statusCode:503);
            if(!await Permits.WaitAsync(0,context.RequestAborted))return Results.StatusCode(429);
            try{
                var users=await Task.Run(()=>LookupUsers(configured,query.Trim()),CancellationToken.None);
                return Results.Json(new{available=true,source="active_directory",organizationId=org,users,authorizationCreated=false});
            }catch(Exception e)when(e is LdapException or DirectoryOperationException or InvalidDataException or System.Security.SecurityException or ArgumentException){return Results.Json(new{available=false,reason="directory_lookup_unavailable"},statusCode:503);}
            finally{Permits.Release();}
        });
        app.MapGet("/api/v1/directory-authentication/{org}/groups",async(string org,string? query,HttpContext context)=>{
            if(!product.Read().Organizations.Any(o=>o.Id==org))return Results.NotFound();
            if(string.IsNullOrWhiteSpace(query)||query.Length is <2 or >128||query.Any(char.IsControl))return Results.BadRequest(new{error="bounded_directory_query_required"});
            var configured=store.Read(org);
            if(!configured.Enabled||!OperatingSystem.IsWindows())return Results.Json(new{available=false,reason="directory_unconfigured"},statusCode:503);
            if(!await Permits.WaitAsync(0,context.RequestAborted))return Results.StatusCode(429);
            try{
                var groups=await Task.Run(()=>LookupGroups(configured,query.Trim()),CancellationToken.None);
                return Results.Json(new{available=true,source="active_directory",organizationId=org,authorizationCreated=false,groups});
            }catch(Exception e)when(e is LdapException or DirectoryOperationException or InvalidDataException or System.Security.SecurityException or ArgumentException){return Results.Json(new{available=false,reason="directory_lookup_unavailable"},statusCode:503);}
            finally{Permits.Release();}
        });
        app.MapPut("/api/v1/directory-authentication/{org}",async(string org,HttpContext context)=>{
            if(!product.Read().Organizations.Any(o=>o.Id==org))return Results.NotFound();
            if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var revision))return Results.BadRequest(new{error="expected_revision_required"});
            byte[] bytes=await ReadBody(context,8192);
            using var doc=JsonDocument.Parse(bytes);ConfigurationStore.Unique(doc.RootElement);
            var next=doc.Deserialize<DirectoryAuthentication>(Json)??throw new InvalidDataException();
            if(next.OrganizationId!=org)return Results.BadRequest(new{error="organization_mismatch"});
            return Results.Json(store.Commit(next,revision,actor(),CommercialAuditReason.Read(context)));
        });
        // No HTTP password endpoint: the authenticated named pipe is the only broker transport.
    }
    public static Task<byte[]> VerifyPipeRequest(byte[] body,ConfigurationStore product,string dataRoot) =>
        VerifyPipeRequest(body, product, dataRoot, null);

    // The broker journal has only a fixed outcome, never request, identity, exception or secret data.
    // Limit emitted events across all pipe clients in this process to 30 per minute.
    internal static async Task<byte[]> VerifyPipeRequestLogged(byte[] body, ConfigurationStore product, string dataRoot,
        Func<HaRoleLease?>? authority, ILogger? logger)
    {
        byte[] response = await VerifyPipeRequest(body, product, dataRoot, authority);
        if (logger is null) return response;
        bool emit;
        lock (BrokerLogGate)
        {
            long now = Stopwatch.GetTimestamp();
            if (Stopwatch.GetElapsedTime(BrokerLogWindow, now) >= TimeSpan.FromMinutes(1))
            { BrokerLogWindow = now; BrokerLogCount = 0; }
            emit = BrokerLogCount < 30;
            if (emit) BrokerLogCount++;
        }
        if (emit)
        {
            // Only our own fixed response format is parsed; never log its contents.
            using var document = JsonDocument.Parse(response);
            bool allowed = document.RootElement.GetProperty("authenticated").GetBoolean();
            try { logger.LogInformation("Directory broker authentication outcome: {Outcome}", allowed ? "accepted" : "denied"); }
            catch (Exception e) when (e is not OutOfMemoryException and not StackOverflowException) { }
        }
        return response;
    }

    internal static Task<byte[]> VerifyPipeRequest(byte[] body, ConfigurationStore product, string dataRoot,
        Func<HaRoleLease?>? localAccountAuthority) =>
        VerifyPipeRequestCore(body, product, dataRoot, localAccountAuthority, AuthenticateRadius);

    internal static async Task<byte[]> VerifyPipeRequestCore(byte[] body, ConfigurationStore product, string dataRoot,
        Func<HaRoleLease?>? localAccountAuthority,
        Func<RadiusHubProvider, string, string, Task<RadSecDecision>> radiusAuthenticate,
        Func<DirectoryAuthentication, string, string, (string Principal, string Sid)?>? directoryAuthenticate = null)
    {
        static byte[] Denied()=>JsonSerializer.SerializeToUtf8Bytes(new{authenticated=false});
        try {
            if(body.Length is <1 or >8192)return Denied();
            using var doc=JsonDocument.Parse(body);ConfigurationStore.Unique(doc.RootElement);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return Denied();
            var login=doc.Deserialize<PipeLogin>(Json)??throw new InvalidDataException();
            if(!VerifyToken(dataRoot,login.Token)||!ProductConfiguration.Id(login.OrganizationId)||string.IsNullOrWhiteSpace(login.Username)||login.Username.Length>256||login.Username.Any(char.IsControl)||string.IsNullOrEmpty(login.Password)||login.Password.Length>1024||login.Password.Contains('\0'))return Denied();
            var configuration = product.Read();
            if(!AttemptBudget.TryEnterScoped(configuration, login.OrganizationId, login.HubId, login.Username))return Denied();
            bool local = login.Username.StartsWith("local\\", StringComparison.Ordinal);
            if (login.ClientCertificateSha256 is not null &&
                (!local || !LocalHubAccounts.ValidCertificateDigest(login.ClientCertificateSha256))) return Denied();
            bool haManaged = product.RequiresAuthority();
            var accountLease = haManaged && local ? localAccountAuthority?.Invoke() : null;
            if (haManaged && accountLease is null) return Denied();
            string localName = local ? login.Username[6..] : "";
            if (local && (!LocalHubAccounts.ValidUsername(localName) || login.Layer is not (2 or 3) ||
                !configuration.Hubs.Any(hub => hub.Id == login.HubId && hub.OrganizationId == login.OrganizationId)))
                return Denied();
            var directoryStore = local ? null : new DirectoryAuthenticationStore(dataRoot);
            var config = directoryStore?.Read(login.OrganizationId);
            if (!local && (config is not { Enabled: true } || !OperatingSystem.IsWindows())) return Denied();
            var accounts = local && !haManaged ? new LocalHubAccounts(dataRoot) : null;
            string mode = login.Layer == 2 ? "l2" : "l3";
            var radius = accounts?.PrepareRadiusAuthentication(login.OrganizationId, login.HubId!, localName, mode);
            string keyInput = radius is not null
                ? login.OrganizationId+"\0radius\0"+login.HubId+"\0"+radius.ProviderUsername.ToUpperInvariant()
                : local
                ? login.OrganizationId+"\0local\0"+login.HubId+"\0"+localName.ToUpperInvariant()
                : login.OrganizationId+"\0"+(login.Username.Contains('@') ? login.Username : login.Username+"@"+config!.Domain).ToUpperInvariant();
            string key=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(keyInput)));
            if(!AttemptBudget.TryReserve(key))return Denied();
            if(!await Permits.WaitAsync(0))return Denied();
            try{
                if (local)
                {
                    LocalHubAccounts.Authentication? authentication;
                    if (radius is not null)
                    {
                        if (product.RequiresAuthority() ||
                            await radiusAuthenticate(radius.Provider, radius.ProviderUsername, login.Password) != RadSecDecision.Accepted)
                            return Denied();
                        var check = new ConfigurationStore.LocalAuthorizationCheck(login.HubId!, radius.Account.SubjectId,
                            login.Layer!.Value, radius.Account.SessionEpoch);
                        // Recheck under the account/provider write lock after the remote call.
                        // Removing or replacing the provider changes the epoch.
                        authentication = product.CheckLocalAuthorizations(login.OrganizationId, [check], null,
                            () => VerifyToken(dataRoot, login.Token))[0] ? radius.Account : null;
                    }
                    else authentication = await Task.Run(() =>
                    {
                        if (!product.RequiresAuthority())
                            return accounts?.VerifySession(login.OrganizationId, login.HubId!, localName, login.Password, mode,
                                login.ClientCertificateSha256);
                        return accountLease is null ? null : product.VerifyHaLocalSession(accountLease, login.OrganizationId,
                            login.HubId!, localName, login.Password, mode, login.ClientCertificateSha256);
                    });
                    return authentication is null ? Denied() : JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        authenticated = true, principal = login.Username, subjectId = authentication.SubjectId, sessionEpoch = authentication.SessionEpoch
                    });
                }
                var identity=await Task.Run(()=>(directoryAuthenticate ?? Authenticate)(config!,login.Username,login.Password));
                // LDAP can block during a source replacement or a broker repin.
                // Recheck the proofs used by this attempt before returning its SID.
                if (identity is null || product.RequiresAuthority() ||
                    directoryStore!.Read(login.OrganizationId) != config || !VerifyToken(dataRoot, login.Token))
                    return Denied();
                return JsonSerializer.SerializeToUtf8Bytes(new
                {
                    authenticated = true, principal = identity.Value.Principal, subjectId = identity.Value.Sid
                });
            }finally{Permits.Release();}
        }catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or ArgumentException or
            LdapException or DirectoryOperationException or System.Security.SecurityException or InvalidOperationException or
            AuthenticationException or CryptographicException or SocketException or OperationCanceledException){return Denied();}
    }
    private static async Task<RadSecDecision> AuthenticateRadius(RadiusHubProvider provider, string username, string password)
    {
        using var identity = CommercialHaConfiguration.OpenCertificate(provider.ClientCertificateId);
        var client = new CommercialRadSecClient(new RadSecEndpoint(provider.Host, provider.Port, provider.NasIdentifier), identity);
        return await client.AuthenticateAsync(username, password, CancellationToken.None);
    }
    sealed record AuthorizationRequest(string Token, string OrganizationId, AuthorizationCheck[] Checks);
    sealed record AuthorizationCheck(string HubId, string SubjectId, int Layer, string? RequiredGroupSid = null, string? SessionEpoch = null);
    static readonly JsonSerializerOptions AuthorizationJson = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false, NumberHandling = JsonNumberHandling.Strict,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, AllowDuplicateProperties = false, MaxDepth = 8
    };
    internal static byte[] UnavailableAuthorization() => JsonSerializer.SerializeToUtf8Bytes(new { available = false, allowed = Array.Empty<bool>() });

    internal static byte[] VerifyAuthorizationRequest(byte[] body, ConfigurationStore product, string root,
        Func<HaRoleLease?>? authority)
    {
        try
        {
            if (body.Length is < 1 or > 49152) return UnavailableAuthorization();
            using var doc = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 8 });
            ConfigurationStore.Unique(doc.RootElement);
            var request = doc.Deserialize<AuthorizationRequest>(AuthorizationJson) ?? throw new InvalidDataException();
            if (!ProductConfiguration.Id(request.OrganizationId) || request.Checks is not { Length: >= 1 and <= 256 } ||
                request.Checks.Any(check => check is null || !ProductConfiguration.Id(check.HubId) ||
                    !LocalHubAccounts.ValidSubjectId(check.SubjectId) || check.Layer is not (2 or 3) || check.RequiredGroupSid is not null) ||
                !VerifyToken(root, request.Token)) return UnavailableAuthorization();
            var checks = request.Checks.Select(check => new ConfigurationStore.LocalAuthorizationCheck(check.HubId, check.SubjectId, check.Layer, check.SessionEpoch ?? "")).ToArray();
            var lease = product.RequiresAuthority() ? authority?.Invoke() : null;
            bool[] allowed = product.CheckLocalAuthorizations(request.OrganizationId, checks, lease, () => VerifyToken(root, request.Token));
            return JsonSerializer.SerializeToUtf8Bytes(new { available = true, allowed });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or
            ArgumentException or System.Security.SecurityException or InvalidOperationException)
        { return UnavailableAuthorization(); }
    }

    internal static Task<byte[]> VerifyAuthorizationRequestAsync(byte[] body, ConfigurationStore product, string root,
        Func<HaRoleLease?>? authority, CancellationToken cancellation) =>
        VerifyAuthorizationRequestCoreAsync(body, product, root, authority, cancellation,
            (organization, subject, group, stop) => CommercialAdPolicyMembershipCore.ResolveAsync(organization, subject, group, product, root, stop));

    // The injected directory resolver permits deterministic concurrency tests;
    // the production entry point above always supplies the real implementation.
    internal static async Task<byte[]> VerifyAuthorizationRequestCoreAsync(byte[] body, ConfigurationStore product, string root,
        Func<HaRoleLease?>? authority, CancellationToken cancellation,
        Func<string, string, string?, CancellationToken, Task<CommercialAdPolicyMembershipCore.Decision>> directoryResolve)
    {
        try
        {
            cancellation.ThrowIfCancellationRequested();
            if (body.Length is < 1 or > 49152) return UnavailableAuthorization();
            using var doc = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 8 });
            ConfigurationStore.Unique(doc.RootElement);
            var request = doc.Deserialize<AuthorizationRequest>(AuthorizationJson) ?? throw new InvalidDataException();
            if (!ProductConfiguration.Id(request.OrganizationId) || request.Checks is not { Length: >= 1 and <= 256 } ||
                request.Checks.Any(check => check is null || !ProductConfiguration.Id(check.HubId) || check.Layer is not (2 or 3)) ||
                !VerifyToken(root, request.Token)) return UnavailableAuthorization();
            // Preserve the original local-only behavior and lease handling exactly.
            if (request.Checks.All(check => check.RequiredGroupSid is null && LocalHubAccounts.ValidSubjectId(check.SubjectId)))
                return VerifyAuthorizationRequest(body, product, root, authority);
            var config = product.Read();
            if (!config.Organizations.Any(org => org.Id == request.OrganizationId) ||
                request.Checks.Any(check => !config.Hubs.Any(hub => hub.OrganizationId == request.OrganizationId && hub.Id == check.HubId)))
                return UnavailableAuthorization();
            // A batch can span several directory queries. A source change after
            // an earlier query must invalidate the entire batch, even when each
            // individual lookup observed a stable source of its own.
            var directoryStore = new DirectoryAuthenticationStore(root);
            var directoryAtStart = directoryStore.Read(request.OrganizationId);
            var allowed = new bool[request.Checks.Length];
            var localChecks = new List<ConfigurationStore.LocalAuthorizationCheck>();
            var localIndices = new List<int>();
            for (int i = 0; i < request.Checks.Length; i++)
            {
                var check = request.Checks[i];
                if (LocalHubAccounts.ValidSubjectId(check.SubjectId))
                {
                    if (check.RequiredGroupSid is not null) return UnavailableAuthorization();
                    localIndices.Add(i);
                    localChecks.Add(new ConfigurationStore.LocalAuthorizationCheck(check.HubId, check.SubjectId, check.Layer, check.SessionEpoch ?? ""));
                }
                else
                {
                    if (check.SessionEpoch is not null) return UnavailableAuthorization();
                    var decision = await directoryResolve(request.OrganizationId,
                        check.SubjectId, check.RequiredGroupSid, cancellation);
                    if (decision == CommercialAdPolicyMembershipCore.Decision.Unavailable) return UnavailableAuthorization();
                    allowed[i] = decision == CommercialAdPolicyMembershipCore.Decision.Allowed;
                }
            }
            cancellation.ThrowIfCancellationRequested();
            var latest = product.Read();
            if (!latest.Organizations.Any(org => org.Id == request.OrganizationId) ||
                request.Checks.Any(check => !latest.Hubs.Any(hub => hub.OrganizationId == request.OrganizationId && hub.Id == check.HubId)))
                return UnavailableAuthorization();
            // Directory queries can block while local Password/RADIUS rights or
            // provider revisions change. Evaluate all local checks together,
            // after external waits, under the same locks used by their writers.
            if (localChecks.Count != 0)
            {
                var lease = product.RequiresAuthority() ? authority?.Invoke() : null;
                bool[] localAllowed = product.CheckLocalAuthorizations(request.OrganizationId, [.. localChecks], lease,
                    () => VerifyToken(root, request.Token));
                for (int i = 0; i < localIndices.Count; i++) allowed[localIndices[i]] = localAllowed[i];
            }
            else if (!VerifyToken(root, request.Token)) return UnavailableAuthorization();
            cancellation.ThrowIfCancellationRequested();
            if (directoryStore.Read(request.OrganizationId) != directoryAtStart) return UnavailableAuthorization();
            return JsonSerializer.SerializeToUtf8Bytes(new { available = true, allowed });
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { throw; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or
            ArgumentException or System.Security.SecurityException or InvalidOperationException)
        { return UnavailableAuthorization(); }
    }

    sealed record PipeLogin(string Token,string OrganizationId,string Username,string Password,string? HubId = null,int? Layer = null,
        string? ClientCertificateSha256 = null);
    internal static bool VerifyToken(string root,string? token)
    {
        if(token is not { Length: 64 } || token.Any(c=>c>127))return false;
        string path=Path.Combine(root,"engine-authentication.token");StorageSecurity.Verify(path,true);
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);if(file.Length!=64)return false;
        byte[] secret=new byte[64],supplied=Encoding.ASCII.GetBytes(token);
        try{file.ReadExactly(secret);return CryptographicOperations.FixedTimeEquals(secret,supplied);}
        finally{CryptographicOperations.ZeroMemory(secret);CryptographicOperations.ZeroMemory(supplied);}
    }
    static object[] LookupUsers(DirectoryAuthentication config,string query)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        using var ldap=new LdapConnection(new LdapDirectoryIdentifier(config.Host,config.Port,true,false)){AuthType=AuthType.Negotiate,Timeout=TimeSpan.FromSeconds(5),AutoBind=false};
        ldap.SessionOptions.ProtocolVersion=3;ldap.SessionOptions.SecureSocketLayer=true;ldap.SessionOptions.ReferralChasing=ReferralChasingOptions.None;
        // The configured service's Windows identity performs a read-only search.
        // No service-account password is collected or stored.
        ldap.Bind();
        static string Escape(string input){var value=new StringBuilder();foreach(char c in input)value.Append(c switch{'\\'=>"\\5c",'*'=>"\\2a",'('=>"\\28",')'=>"\\29",'\0'=>"\\00",_=>c.ToString()});return value.ToString();}
        var request=DomainScopedSearch(config.SearchBase,
            "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName="+Escape(query)+"*)(userPrincipalName="+Escape(query)+"*)))",
            32, TimeSpan.FromSeconds(5), "objectSid", "userPrincipalName", "displayName", "userAccountControl");
        return ReadDirectoryUsers((SearchResponse)ldap.SendRequest(request), config.Domain);
    }

    [SupportedOSPlatform("windows")]
    static object[] ReadDirectoryUsers(SearchResponse response, string domain)
    {
        RequireCompleteDirectorySearch(response);
        var users=new List<object>();
        foreach(SearchResultEntry entry in response.Entries){
            if(entry.Attributes["objectSid"]?[0] is not byte[] bytes||entry.Attributes["userPrincipalName"]?[0] is not string principal||!principal.EndsWith("@"+domain,StringComparison.OrdinalIgnoreCase))continue;
            var sid=new SecurityIdentifier(bytes,0).Value;
            bool enabled=entry.Attributes["userAccountControl"]?[0] is string flags&&int.TryParse(flags,out var control)&&(control&2)==0;
            users.Add(new{subjectId=sid,principal,displayName=entry.Attributes["displayName"]?[0] as string??principal,enabled});
        }
        return users.ToArray();
    }
    static object[] LookupGroups(DirectoryAuthentication config,string query)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        using var ldap=new LdapConnection(new LdapDirectoryIdentifier(config.Host,config.Port,true,false)){AuthType=AuthType.Negotiate,Timeout=TimeSpan.FromSeconds(5),AutoBind=false};
        ldap.SessionOptions.ProtocolVersion=3;ldap.SessionOptions.SecureSocketLayer=true;ldap.SessionOptions.ReferralChasing=ReferralChasingOptions.None;
        ldap.Bind();
        static string Escape(string input){var value=new StringBuilder();foreach(char c in input)value.Append(c switch{'\\'=>"\\5c",'*'=>"\\2a",'('=>"\\28",')'=>"\\29",'\0'=>"\\00",_=>c.ToString()});return value.ToString();}
        string prefix=Escape(query)+"*";
        var request=DomainScopedSearch(config.SearchBase,
            "(&(objectCategory=group)(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648)(|(displayName="+prefix+")(sAMAccountName="+prefix+")(name="+prefix+")))",
            32, TimeSpan.FromSeconds(5), "objectSid", "displayName", "sAMAccountName", "name", "groupType");
        var response=(SearchResponse)ldap.SendRequest(request);
        RequireCompleteDirectorySearch(response);
        var groups=new List<object>();var seen=new HashSet<string>(StringComparer.Ordinal);
        foreach(SearchResultEntry entry in response.Entries){
            if(entry.Attributes["objectSid"]?.Count!=1||entry.Attributes["objectSid"][0] is not byte[] bytes||
               entry.Attributes["groupType"]?.Count!=1||entry.Attributes["groupType"][0] is not string flags||
               !int.TryParse(flags,out int kind)||(unchecked((uint)kind)&0x80000000u)==0)continue;
            var sid=new SecurityIdentifier(bytes,0);
            // The managed membership resolver accepts canonical domain-account SIDs only.
            if(sid.AccountDomainSid is null||sid.Value.Split('-').Length!=8||!seen.Add(sid.Value))continue;
            string? name=entry.Attributes["displayName"]?.Count==1?entry.Attributes["displayName"][0] as string:null;
            if(string.IsNullOrWhiteSpace(name))name=entry.Attributes["sAMAccountName"]?.Count==1?entry.Attributes["sAMAccountName"][0] as string:null;
            if(string.IsNullOrWhiteSpace(name))name=entry.Attributes["name"]?.Count==1?entry.Attributes["name"][0] as string:null;
            if(string.IsNullOrWhiteSpace(name)||name.Length>256||name.Any(char.IsControl))continue;
            groups.Add(new{groupSid=sid.Value,displayName=name});
        }
        return groups.ToArray();
    }
    static (string Principal,string Sid)? Authenticate(DirectoryAuthentication config,string username,string password)
    {
        if(!OperatingSystem.IsWindows())return null;
        string principal;
        if(username.Contains('\\'))return null; // UPN or unqualified name; never select another domain implicitly.
        if(username.Contains('@')){if(!username.EndsWith("@"+config.Domain,StringComparison.OrdinalIgnoreCase)||username.Count(c=>c=='@')!=1)return null;principal=username;}
        else principal=username+"@"+config.Domain;
        using var ldap=new LdapConnection(new LdapDirectoryIdentifier(config.Host,config.Port,true,false)){AuthType=AuthType.Basic,Timeout=TimeSpan.FromSeconds(5),AutoBind=false};
        ldap.SessionOptions.ProtocolVersion=3;
        ldap.SessionOptions.SecureSocketLayer=true;
        ldap.SessionOptions.ReferralChasing=ReferralChasingOptions.None;
        // OS certificate/hostname validation remains enabled. No permissive callback.
        ldap.Bind(new NetworkCredential(principal,password));
        static string Filter(string input){var b=new StringBuilder();foreach(char c in input)b.Append(c switch{'\\'=>"\\5c",'*'=>"\\2a",'('=>"\\28",')'=>"\\29",'\0'=>"\\00",_=>c.ToString()});return b.ToString();}
        var request=DomainScopedSearch(config.SearchBase,
            "(&(objectCategory=person)(objectClass=user)(userPrincipalName="+Filter(principal)+"))",
            2, TimeSpan.FromSeconds(5), "objectSid", "userPrincipalName", "userAccountControl");
        return ReadAuthenticatedPrincipal((SearchResponse)ldap.SendRequest(request), principal);
    }

    [SupportedOSPlatform("windows")]
    static (string Principal,string Sid)? ReadAuthenticatedPrincipal(SearchResponse response, string principal)
    {
        RequireCompleteDirectorySearch(response);
        if(response.Entries.Count!=1)return null;
        var entry=response.Entries[0];
        if(entry.Attributes["objectSid"]?[0] is not byte[] sidBytes||entry.Attributes["userPrincipalName"]?[0] is not string actual||!actual.Equals(principal,StringComparison.OrdinalIgnoreCase)||entry.Attributes["userAccountControl"]?[0] is not string flags||!int.TryParse(flags,out var control)||(control&2)!=0)return null;
        var sid=new SecurityIdentifier(sidBytes,0);
        return (actual,sid.Value);
    }

    static void RequireCompleteDirectorySearch(SearchResponse response)
    {
        if (response.ResultCode != ResultCode.Success || response.References.Count != 0)
            throw new InvalidDataException("Incomplete directory response");
    }

    internal static SearchRequest DomainScopedSearch(string searchBase, string filter, int sizeLimit,
        TimeSpan timeLimit, params string[] attributes)
    {
        var request = new SearchRequest(searchBase, filter, SearchScope.Subtree, attributes)
            { SizeLimit = sizeLimit, TimeLimit = timeLimit };
        // AD can return continuation references from the domain root even when
        // the client does not chase them. Require the server to stay in this domain.
        request.Controls.Add(new DomainScopeControl { IsCritical = true });
        return request;
    }
    internal static async Task<byte[]> ReadBody(HttpContext context,int maximum)
    {
        if(!context.Request.HasJsonContentType()||context.Request.ContentLength is null or <1||context.Request.ContentLength>maximum)throw new InvalidDataException("Bounded JSON required");
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);deadline.CancelAfter(TimeSpan.FromSeconds(10));
        using var memory=new MemoryStream();byte[] buffer=new byte[1024];
        try{int count;while((count=await context.Request.Body.ReadAsync(buffer,deadline.Token))!=0){if(memory.Length+count>maximum)throw new InvalidDataException();memory.Write(buffer,0,count);}return memory.ToArray();}
        finally{CryptographicOperations.ZeroMemory(buffer);if(memory.TryGetBuffer(out var segment))CryptographicOperations.ZeroMemory(segment.AsSpan());}
    }
}

// Membership is evidence for a policy compiler, not a policy grant.
public static class CommercialAdPolicyMembershipCore
{
    public enum Decision { Denied, Allowed, Unavailable }
    public delegate Task<Decision> DirectoryQuery(DirectoryAuthentication configuration, string userSid,
        string? groupSid, CancellationToken cancellation);
    static readonly SemaphoreSlim Permits = new(8, 8);
    static readonly TimeSpan Budget = TimeSpan.FromSeconds(15);
    internal const int MaximumManagedGroupMembers = 128;
    internal sealed record EnabledGroupMember(string SubjectId, string Principal, string DisplayName);

    internal static async Task<(EnabledGroupMember[] Members, string? DisplayName)> ListEnabledGroupMembers(string organizationId, string groupSid,
        ConfigurationStore product, string dataRoot, CancellationToken cancellation)
    {
        if (!OperatingSystem.IsWindows() || !product.Read().Organizations.Any(org => org.Id == organizationId))
            throw new InvalidDataException("managed_directory_unavailable");
        var store = new DirectoryAuthenticationStore(dataRoot);
        var config = store.Read(organizationId);
        DirectoryAuthentication.Validate(config);
        if (!config.Enabled || config.OrganizationId != organizationId)
            throw new InvalidDataException("managed_directory_unavailable");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(Budget);
        var stop = deadline.Token;
        if (!await Permits.WaitAsync(0, stop)) throw new InvalidDataException("managed_directory_unavailable");
        var work = Task.Run(() =>
        {
            try { return OperatingSystem.IsWindows() ? QueryGroupMembers(config, groupSid, stop) : throw new PlatformNotSupportedException(); }
            finally { Permits.Release(); }
        }, CancellationToken.None);
        try
        {
            var result = await work.WaitAsync(stop);
            if (store.Read(organizationId) != config || !product.Read().Organizations.Any(org => org.Id == organizationId))
                throw new InvalidDataException("managed_directory_unavailable");
            return result;
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested)
        { throw new InvalidDataException("managed_directory_unavailable"); }
    }

    [SupportedOSPlatform("windows")]
    static (EnabledGroupMember[] Members, string? DisplayName) QueryGroupMembers(DirectoryAuthentication config, string group, CancellationToken cancellation)
    {
        try
        {
            using var ldap = OpenMembershipConnection(config, cancellation);
            var target = FindSecurityGroup(ldap, config.SearchBase, group, cancellation) ??
                throw new InvalidDataException("managed_security_group_unavailable");
            string filter = "(&(objectCategory=person)(objectClass=user)(userPrincipalName=*@" + Escape(config.Domain) +
                ")(!(userAccountControl:1.2.840.113556.1.4.803:=2))(memberOf:1.2.840.113556.1.4.1941:=" + Escape(target.DistinguishedName) + "))";
            var query = CommercialDirectoryAuthenticationApi.DomainScopedSearch(config.SearchBase, filter,
                MaximumManagedGroupMembers + 1, TimeSpan.FromSeconds(5),
                "objectSid", "userPrincipalName", "userAccountControl", "displayName");
            var response = (SearchResponse)ldap.SendRequest(query, TimeSpan.FromSeconds(5));
            cancellation.ThrowIfCancellationRequested();
            if (response.ResultCode == ResultCode.SizeLimitExceeded)
                throw new InvalidDataException("managed_group_member_limit");
            if (response.ResultCode != ResultCode.Success || response.References.Count != 0)
                throw new InvalidDataException("managed_directory_unavailable");
            if (response.Entries.Count > MaximumManagedGroupMembers) throw new InvalidDataException("managed_group_member_limit");
            var members = new Dictionary<string, EnabledGroupMember>(StringComparer.Ordinal);
            foreach (SearchResultEntry entry in response.Entries)
            {
                if (entry.Attributes["objectSid"]?.Count != 1 || entry.Attributes["objectSid"][0] is not byte[] sidBytes)
                    throw new InvalidDataException("managed_directory_unavailable");
                string user = new SecurityIdentifier(sidBytes, 0).Value;
                string? principal = EnabledPrincipal(entry, config.Domain);
                if (!ValidPair(user, group) || principal is not { Length: > 0 and <= 1024 } || principal.Any(char.IsControl))
                    throw new InvalidDataException("managed_directory_unavailable");
                string name = DirectoryDisplayName(entry.Attributes["displayName"]?[0] as string) ?? principal;
                if (!members.TryAdd(user, new EnabledGroupMember(user, principal, name)))
                    throw new InvalidDataException("managed_directory_unavailable");
            }
            string? groupName = DirectoryDisplayName(target.Attributes["displayName"]?[0] as string) ??
                DirectoryDisplayName(target.Attributes["name"]?[0] as string);
            return (members.Values.OrderBy(entry => entry.SubjectId, StringComparer.Ordinal).ToArray(), groupName);
        }
        catch (DirectoryOperationException error) when (error.Response?.ResultCode == ResultCode.SizeLimitExceeded)
        { throw new InvalidDataException("managed_group_member_limit"); }
        catch (Exception error) when (error is DirectoryOperationException or LdapException or ArgumentException)
        { throw new InvalidDataException("managed_directory_unavailable"); }
    }

    private static string? DirectoryDisplayName(string? name) => name is { Length: > 0 and <= 1024 } &&
        !string.IsNullOrWhiteSpace(name) && !name.Any(char.IsControl) ? name : null;

    // The injected query is a test seam; production callers use the overload below.
    public static async Task<Decision> ResolveAsync(string organizationId, string userSid, string? groupSid,
        Func<string, bool> organizationExists, Func<string, DirectoryAuthentication> readConfiguration,
        DirectoryQuery query, CancellationToken cancellation)
    {
        try
        {
            cancellation.ThrowIfCancellationRequested();
            if (!OperatingSystem.IsWindows() || !ProductConfiguration.Id(organizationId) ||
                !ValidPair(userSid, groupSid) || !organizationExists(organizationId)) return Decision.Denied;
            var config = readConfiguration(organizationId);
            DirectoryAuthentication.Validate(config);
            if (!config.Enabled || config.OrganizationId != organizationId) return Decision.Denied;
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(Budget);
            var result = await query(config, userSid, groupSid, deadline.Token).WaitAsync(deadline.Token);
            if (!organizationExists(organizationId) || readConfiguration(organizationId) != config)
                return Decision.Unavailable;
            return result is Decision.Allowed or Decision.Denied ? result : Decision.Unavailable;
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { throw; }
        catch (Exception e) when (e is not OutOfMemoryException and not StackOverflowException)
        { return Decision.Unavailable; }
    }

    public static Task<Decision> ResolveAsync(string organizationId, string userSid, string? groupSid,
        ConfigurationStore product, string dataRoot, CancellationToken cancellation) =>
        ResolveAsync(organizationId, userSid, groupSid,
            org => product.Read().Organizations.Any(item => item.Id == org),
            org => new DirectoryAuthenticationStore(dataRoot).Read(org), QueryAsync, cancellation);

    [SupportedOSPlatform("windows")]
    static bool ValidPair(string user, string? group)
    {
        try
        {
            var u = new SecurityIdentifier(user);
            if (u.Value != user || u.Value.Split('-').Length != 8 || u.AccountDomainSid is null) return false;
            if (group is null) return true;
            var g = new SecurityIdentifier(group);
            return g.Value == group && g.Value.Split('-').Length == 8 &&
                g.AccountDomainSid is not null && u.AccountDomainSid.Equals(g.AccountDomainSid) && !u.Equals(g);
        }
        catch (Exception e) when (e is ArgumentException or SystemException) { return false; }
    }

    static async Task<Decision> QueryAsync(DirectoryAuthentication config, string user, string? group, CancellationToken cancellation)
    {
        if (!OperatingSystem.IsWindows()) return Decision.Unavailable;
        if (!await Permits.WaitAsync(0, cancellation)) return Decision.Unavailable;
        // Keep the permit until the synchronous LDAP operation actually terminates, even on cancellation.
        return await Task.Run(() =>
        {
            try { return OperatingSystem.IsWindows() ? Query(config, user, group, cancellation) : Decision.Unavailable; }
            finally { Permits.Release(); }
        }, CancellationToken.None);
    }

    [SupportedOSPlatform("windows")]
    static LdapConnection OpenMembershipConnection(DirectoryAuthentication config, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var ldap = new LdapConnection(new LdapDirectoryIdentifier(config.Host, config.Port, true, false))
            { AuthType = AuthType.Negotiate, Timeout = TimeSpan.FromSeconds(4), AutoBind = false };
        try
        {
            ldap.SessionOptions.ProtocolVersion = 3;
            ldap.SessionOptions.SecureSocketLayer = true;
            ldap.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            ldap.Bind(); // Windows service identity; default OS TLS validation.
            return ldap;
        }
        catch { ldap.Dispose(); throw; }
    }

    static string? EnabledPrincipal(SearchResultEntry entry, string domain) =>
        entry.Attributes["userPrincipalName"]?.Count == 1 && entry.Attributes["userPrincipalName"][0] is string upn &&
        upn.Count(c => c == '@') == 1 && upn.EndsWith("@" + domain, StringComparison.OrdinalIgnoreCase) &&
        entry.Attributes["userAccountControl"]?.Count == 1 && entry.Attributes["userAccountControl"][0] is string flags &&
        int.TryParse(flags, out int control) && (control & 2) == 0 ? upn : null;

    [SupportedOSPlatform("windows")]
    static SearchResultEntry? FindSecurityGroup(LdapConnection ldap, string searchBase, string group, CancellationToken cancellation)
    {
        var groups = Search(ldap, searchBase, "(&(objectCategory=group)(objectSid=" + SidFilter(group) + "))", cancellation,
            "objectSid", "groupType", "displayName", "name");
        if (groups.Entries.Count != 1) return null;
        var entry = groups.Entries[0];
        return MatchesSid(entry, group) && entry.Attributes["groupType"]?.Count == 1 &&
            entry.Attributes["groupType"][0] is string groupType && int.TryParse(groupType, out int kind) &&
            (unchecked((uint)kind) & 0x80000000u) != 0 && !string.IsNullOrWhiteSpace(entry.DistinguishedName) &&
            entry.DistinguishedName.Length <= 2048 ? entry : null;
    }

    [SupportedOSPlatform("windows")]
    static Decision Query(DirectoryAuthentication config, string user, string? group, CancellationToken cancellation)
    {
        using var ldap = OpenMembershipConnection(config, cancellation);
        string userFilter = "(objectSid=" + SidFilter(user) + ")";
        string filter = "(&(objectCategory=person)(objectClass=user)" + userFilter + ")";
        var users = Search(ldap, config.SearchBase, filter, cancellation, "objectSid", "userPrincipalName", "userAccountControl");
        if (users.Entries.Count != 1) return Decision.Denied;
        var person = users.Entries[0];
        if (!MatchesSid(person, user) || EnabledPrincipal(person, config.Domain) is not { } upn) return Decision.Denied;
        if (group is null) return Decision.Allowed;
        if (FindSecurityGroup(ldap, config.SearchBase, group, cancellation) is not { } entry) return Decision.Denied;
        // AD's matching-rule-in-chain covers nested memberOf links. Primary-group membership
        // is not represented by memberOf and is deliberately denied by this contract.
        string nested = "(&" + filter + "(memberOf:1.2.840.113556.1.4.1941:=" + Escape(entry.DistinguishedName) + "))";
        var members = Search(ldap, config.SearchBase, nested, cancellation, "objectSid", "userAccountControl", "userPrincipalName");
        if (members.Entries.Count != 1 || !MatchesSid(members.Entries[0], user)) return Decision.Denied;
        var member = members.Entries[0];
        return member.Attributes["userAccountControl"]?.Count == 1 &&
            member.Attributes["userAccountControl"][0] is string currentFlags && int.TryParse(currentFlags, out int currentControl) &&
            (currentControl & 2) == 0 && member.Attributes["userPrincipalName"]?.Count == 1 &&
            member.Attributes["userPrincipalName"][0] is string currentUpn && currentUpn.Equals(upn, StringComparison.OrdinalIgnoreCase)
            ? Decision.Allowed : Decision.Denied;
    }

    static SearchResponse Search(LdapConnection ldap, string root, string filter, CancellationToken cancellation, params string[] attributes)
    {
        cancellation.ThrowIfCancellationRequested();
        var request = CommercialDirectoryAuthenticationApi.DomainScopedSearch(root, filter,
            2, TimeSpan.FromSeconds(4), attributes);
        var response = (SearchResponse)ldap.SendRequest(request, TimeSpan.FromSeconds(4));
        cancellation.ThrowIfCancellationRequested();
        if (response.ResultCode != ResultCode.Success || response.References.Count != 0)
            throw new InvalidDataException("Incomplete directory response");
        return response;
    }

    [SupportedOSPlatform("windows")]
    static bool MatchesSid(SearchResultEntry entry, string expected) =>
        entry.Attributes["objectSid"]?.Count == 1 && entry.Attributes["objectSid"][0] is byte[] bytes &&
        new SecurityIdentifier(bytes, 0).Value == expected;
    [SupportedOSPlatform("windows")]
    static string SidFilter(string value)
    {
        var sid = new SecurityIdentifier(value); var bytes = new byte[sid.BinaryLength]; sid.GetBinaryForm(bytes, 0);
        return string.Concat(bytes.Select(b => $"\\{b:X2}"));
    }
    static string Escape(string value) => value.Replace("\\", "\\5c", StringComparison.Ordinal)
        .Replace("*", "\\2a", StringComparison.Ordinal).Replace("(", "\\28", StringComparison.Ordinal)
        .Replace(")", "\\29", StringComparison.Ordinal).Replace("\0", "\\00", StringComparison.Ordinal);
}
