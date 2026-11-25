using System.Collections.Concurrent;
using System.DirectoryServices.Protocols;
using System.Net;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

public static class CommercialDirectoryAuthenticationApi
{
    static readonly SemaphoreSlim Permits=new(8,8);
    static readonly ConcurrentDictionary<string,DateTimeOffset> LastAttempts=new();
    static readonly Queue<DateTimeOffset> GlobalAttempts=new();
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

    internal static async Task<byte[]> VerifyPipeRequest(byte[] body, ConfigurationStore product, string dataRoot,
        Func<HaRoleLease?>? localAccountAuthority)
    {
        static byte[] Denied()=>JsonSerializer.SerializeToUtf8Bytes(new{authenticated=false});
        try {
            if(body.Length is <1 or >8192)return Denied();
            using var doc=JsonDocument.Parse(body);ConfigurationStore.Unique(doc.RootElement);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return Denied();
            var login=doc.Deserialize<PipeLogin>(Json)??throw new InvalidDataException();
            if(!VerifyToken(dataRoot,login.Token)||!ProductConfiguration.Id(login.OrganizationId)||string.IsNullOrWhiteSpace(login.Username)||login.Username.Length>256||login.Username.Any(char.IsControl)||string.IsNullOrEmpty(login.Password)||login.Password.Length>1024||login.Password.Contains('\0'))return Denied();
            var configuration = product.Read();
            if(!configuration.Organizations.Any(o=>o.Id==login.OrganizationId))return Denied();
            bool local = login.Username.StartsWith("local\\", StringComparison.Ordinal);
            bool haManaged = product.RequiresAuthority();
            var accountLease = haManaged && local ? localAccountAuthority?.Invoke() : null;
            if (haManaged && accountLease is null) return Denied();
            string localName = local ? login.Username[6..] : "";
            if (local && (!LocalHubAccounts.ValidUsername(localName) || login.Layer is not (2 or 3) ||
                !configuration.Hubs.Any(hub => hub.Id == login.HubId && hub.OrganizationId == login.OrganizationId)))
                return Denied();
            var config = local ? null : new DirectoryAuthenticationStore(dataRoot).Read(login.OrganizationId);
            if (!local && (config is not { Enabled: true } || !OperatingSystem.IsWindows())) return Denied();
            var now=DateTimeOffset.UtcNow;
            string keyInput = local
                ? login.OrganizationId+"\0local\0"+login.HubId+"\0"+localName.ToUpperInvariant()
                : login.OrganizationId+"\0"+(login.Username.Contains('@') ? login.Username : login.Username+"@"+config!.Domain).ToUpperInvariant();
            string key=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(keyInput)));
            lock(GlobalAttempts){while(GlobalAttempts.TryPeek(out var at)&&at<now.AddMinutes(-1))GlobalAttempts.Dequeue();if(GlobalAttempts.Count>=60)return Denied();GlobalAttempts.Enqueue(now);}
            lock(LastAttempts){
                if(LastAttempts.TryGetValue(key,out var previous)&&previous>now.AddSeconds(-3))return Denied();
                if(LastAttempts.Count>=4096){foreach(var entry in LastAttempts.Where(e=>e.Value<now.AddMinutes(-10)))LastAttempts.TryRemove(entry.Key,out _);if(LastAttempts.Count>=4096)return Denied();}
                LastAttempts[key]=now;
            }
            if(!await Permits.WaitAsync(0))return Denied();
            try{
                if (local)
                {
                    string mode = login.Layer == 2 ? "l2" : "l3";
                    string? subject = await Task.Run(() =>
                    {
                        if (!product.RequiresAuthority())
                            return new LocalHubAccounts(dataRoot).Verify(login.OrganizationId, login.HubId!, localName,
                                login.Password, mode);
                        return accountLease is null ? null : product.VerifyHaLocalAccount(accountLease, login.OrganizationId,
                            login.HubId!, localName, login.Password, mode);
                    });
                    return subject is null ? Denied() : JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        authenticated = true, principal = login.Username, subjectId = subject
                    });
                }
                var identity=await Task.Run(()=>Authenticate(config!,login.Username,login.Password));
                return identity is null || product.RequiresAuthority()?Denied():JsonSerializer.SerializeToUtf8Bytes(new{authenticated=true,principal=identity.Value.Principal,subjectId=identity.Value.Sid});
            }finally{Permits.Release();}
        }catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or ArgumentException or LdapException or DirectoryOperationException or System.Security.SecurityException or InvalidOperationException){return Denied();}
    }
    sealed record AuthorizationRequest(string Token, string OrganizationId, AuthorizationCheck[] Checks);
    sealed record AuthorizationCheck(string HubId, string SubjectId, int Layer);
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
                    !LocalHubAccounts.ValidSubjectId(check.SubjectId) || check.Layer is not (2 or 3)) ||
                !VerifyToken(root, request.Token)) return UnavailableAuthorization();
            var checks = request.Checks.Select(check => new ConfigurationStore.LocalAuthorizationCheck(check.HubId, check.SubjectId, check.Layer)).ToArray();
            var lease = product.RequiresAuthority() ? authority?.Invoke() : null;
            bool[] allowed = product.CheckLocalAuthorizations(request.OrganizationId, checks, lease, () => VerifyToken(root, request.Token));
            return JsonSerializer.SerializeToUtf8Bytes(new { available = true, allowed });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or
            ArgumentException or System.Security.SecurityException or InvalidOperationException)
        { return UnavailableAuthorization(); }
    }

    sealed record PipeLogin(string Token,string OrganizationId,string Username,string Password,string? HubId = null,int? Layer = null);
    static bool VerifyToken(string root,string? token)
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
        var request=new SearchRequest(config.SearchBase,"(&(objectCategory=person)(objectClass=user)(|(sAMAccountName="+Escape(query)+"*)(userPrincipalName="+Escape(query)+"*)))",SearchScope.Subtree,"objectSid","userPrincipalName","displayName","userAccountControl"){SizeLimit=32,TimeLimit=TimeSpan.FromSeconds(5)};
        var response=(SearchResponse)ldap.SendRequest(request);var users=new List<object>();
        foreach(SearchResultEntry entry in response.Entries){
            if(entry.Attributes["objectSid"]?[0] is not byte[] bytes||entry.Attributes["userPrincipalName"]?[0] is not string principal||!principal.EndsWith("@"+config.Domain,StringComparison.OrdinalIgnoreCase))continue;
            var sid=new SecurityIdentifier(bytes,0).Value;
            bool enabled=entry.Attributes["userAccountControl"]?[0] is string flags&&int.TryParse(flags,out var control)&&(control&2)==0;
            users.Add(new{subjectId=sid,principal,displayName=entry.Attributes["displayName"]?[0] as string??principal,enabled});
        }
        return users.ToArray();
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
        var request=new SearchRequest(config.SearchBase,"(&(objectCategory=person)(objectClass=user)(userPrincipalName="+Filter(principal)+"))",SearchScope.Subtree,"objectSid","userPrincipalName","userAccountControl"){SizeLimit=2,TimeLimit=TimeSpan.FromSeconds(5)};
        var response=(SearchResponse)ldap.SendRequest(request);
        if(response.Entries.Count!=1)return null;
        var entry=response.Entries[0];
        if(entry.Attributes["objectSid"]?[0] is not byte[] sidBytes||entry.Attributes["userPrincipalName"]?[0] is not string actual||!actual.Equals(principal,StringComparison.OrdinalIgnoreCase)||entry.Attributes["userAccountControl"]?[0] is not string flags||!int.TryParse(flags,out var control)||(control&2)!=0)return null;
        var sid=new SecurityIdentifier(sidBytes,0);
        return (actual,sid.Value);
    }
    static async Task<byte[]> ReadBody(HttpContext context,int maximum)
    {
        if(!context.Request.HasJsonContentType()||context.Request.ContentLength is null or <1||context.Request.ContentLength>maximum)throw new InvalidDataException("Bounded JSON required");
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);deadline.CancelAfter(TimeSpan.FromSeconds(10));
        using var memory=new MemoryStream();byte[] buffer=new byte[1024];
        try{int count;while((count=await context.Request.Body.ReadAsync(buffer,deadline.Token))!=0){if(memory.Length+count>maximum)throw new InvalidDataException();memory.Write(buffer,0,count);}return memory.ToArray();}
        finally{CryptographicOperations.ZeroMemory(buffer);if(memory.TryGetBuffer(out var segment))CryptographicOperations.ZeroMemory(segment.AsSpan());}
    }
}
