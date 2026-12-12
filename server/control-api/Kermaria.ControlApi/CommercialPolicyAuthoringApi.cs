using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

// The host MUST put these POST routes behind its administrator authentication,
// same-origin/CSRF checks and HTTPS (or its existing loopback boundary).
// Review is session-bound, short-lived, single-use, and covers the complete request.
public static partial class CommercialPolicyAuthoringApi
{
    public sealed record Binding(int[] CertificateDer,string OrganizationId,string HubId,uint PortId,ushort VlanId,int[] SourceMac,uint? MaxUnicastFramesPerSecond=null);
    public sealed record SubjectBinding(string OrganizationId,string SubjectSid,string HubId,uint PortId,ushort VlanId,int[] SourceMac,string[] AllowedModes,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? RequiredGroupSid=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] HubSignedCertificateIdentity? SignedCertificate=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingDefault)] bool RequireDirectoryFreshness=false,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] uint? MaxUnicastFramesPerSecond=null);
    public sealed record CertificateModeGrant(string HubId,string CertificateSha256,string[] AllowedModes);
    public sealed record IpsecTunnelGrant(string TunnelId, string ConfigurationSha256);
    public sealed record LocalAccountFreshness(string HubId,ushort MaxStaleSeconds);
    public sealed record EthernetBridge(uint PortId,string InterfaceId,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] EthernetBridgeTrunk? Trunk = null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] uint? MaxUnicastFramesPerSecond = null);
    public sealed record EthernetBridgeTrunk(ushort[] AllowedVlans, ushort? NativeVlan = null);
    public sealed record EthernetSegment(string HubId,ushort VlanId,EthernetBridge? Bridge);
    public sealed record Rule(string OrganizationId,string HubId,uint FromPort,uint ToPort);
    public sealed record PeerUnicastQuota(string HubId,uint FromPort,uint ToPort,uint MaxFramesPerSecond,string Authorization);
    public sealed record IpAccessRule(string HubId,string Action,string Protocol,string Source,string Destination,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] int? Port);
    public sealed record Neighbor(string Address,int[] Mac);
    public sealed record RouterInterface(string Id,string HubId,uint PortId,ushort VlanId,string Address,string Network,byte Prefix,int[] Mac,ushort Mtu,Neighbor[] Neighbors);
    public sealed record Permit(string From,string To);
    public sealed record Route(string Prefix,string NextHop);
    public sealed record Dns(string Suffix,string[] Servers);
    public sealed record ClientNetwork(string HubId,uint PortId,string CertificateSha256,Route[] Routes,Dns[] Dns);
    public sealed record RoutedPeerLimit(string PeerAddress,string PeerHubId,
        [property:JsonNumberHandling(JsonNumberHandling.Strict)] uint PeerPortId,string PeerSubjectSid,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull),JsonNumberHandling(JsonNumberHandling.Strict)] uint? FromSubjectFramesPerSecond=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull),JsonNumberHandling(JsonNumberHandling.Strict)] uint? ToSubjectFramesPerSecond=null);
    public sealed record SubjectNetwork(string HubId,uint PortId,string SubjectSid,Route[] Routes,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] Dns[]? Dns=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] RoutedPeerLimit[]? RoutedPeerLimits=null);
    public sealed record Router(RouterInterface[] Interfaces,Permit[] Permits,[property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] ClientNetwork[]? ClientNetworks=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] SubjectNetwork[]? SubjectNetworks=null);
    public sealed record Policy(ushort Version,bool LabOnly,string OrganizationId,ulong Revision,ulong IssuedAt,ulong ExpiresAt,
        int MaxSessions,int QueueCapacity,Binding[] Bindings,Rule[] Rules,string[] RevokedSubjects,Router? Router,SubjectBinding[] SubjectBindings,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] CertificateModeGrant[]? CertificateModeGrants=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] EthernetSegment[]? EthernetSegments=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] IpsecTunnelGrant[]? IpsecTunnels=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] LocalAccountFreshness[]? LocalAccountFreshness=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] IpAccessRule[]? IpAccessRules=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] PeerUnicastQuota[]? PeerUnicastQuotas=null);
    public sealed record Checkpoint(ulong Revision,string PublicationSha256);
    public sealed record Approval(ushort Version,string Mode,string Operation,string AuthorityId,string OrganizationId,string Owner,string Custodian,
        ulong ApprovedAt,ulong ExpiresAt,string PolicySha256,string ProfileSha256,string? PublicKeySha256,Checkpoint? BaseCheckpoint,
        string RevocationReviewSha256,string[] ExcludedAuthoritySha256,string[] RequiredRevokedSubjects,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] ulong? PolicyExpiresAt=null);
    public sealed record IssuerRequest(Policy Policy,Approval Approval,string IssuerPath,string PublicKeyPath);
    public sealed record PublicationRequest(Policy Policy,Approval Approval,string IssuerPath,string PublicKeyPath,
        string? PreviousHistory,string? TrustAnchor,string? TrustAnchorSha256);
    public sealed record AuthoringRequest(string Operation,IssuerRequest? Issuer,PublicationRequest? Publication);
    public sealed record Confirmation(AuthoringRequest Request,string ConfirmationSha256);
    // A profile is a proposal, not signed network rights or a VPN admission.
    public sealed record ProfileInput(string DisplayName,string Organization,string Hub,string DeploymentScope,
        string LocalMac,string PeerMac,string LocalIp,string PeerIp,uint Port,ushort Vlan,ulong Revision,
        string AdapterName,string TransportLocalIp,string TransportRemoteIp,ushort TransportRemotePort,string ServerName,
        string? RootCertificatePath,string? ServerCertificatePath,string? ClientCertificatePath,bool AutomaticTransportBinding,string Authentication,
        string? RootCertificateDerBase64=null,string? ServerCertificateDerBase64=null,string? ClientCertificateDerBase64=null,bool EmbedRoot=false,bool EthernetDhcp=false,
        ProfileFallbackInput[]? TlsFallbacks=null,string[]? AdditionalServerCertificateDerBase64=null);
    public sealed record ProfileFallbackInput(string Address,ushort Port,string? ServerCertificateDerBase64=null,string[]? AdditionalServerCertificateDerBase64=null);
    public sealed record ProfileConfirmation(string ConfirmationSha256);
    public sealed record CertificateSelection(string CertificatePath);
    public sealed record CertificateUpload(string CertificateDerBase64);
    public sealed record AuthoritySelection(string OrganizationId,string AuthorityId);
    public sealed record TrustSelection(string OrganizationId,string AuthorityId,string TrustPath,string TrustSha256,string CheckpointPath,string CheckpointSha256,bool IndependentProvisioningConfirmed);
    public sealed record TrustConfirmation(TrustSelection Selection,string ConfirmationSha256);
    public sealed record TrustFileSelection(string Kind,string Path);
    public sealed record PlaceTrustRequest(string OrganizationId,string AuthorityId,ulong Revision,bool AcceptSameMachineCustody,
        string? ExpectedPolicySha256=null,string? ExpectedTrustSha256=null);
    public sealed record PlaceTrustConfirmation(PlaceTrustRequest Request,string ConfirmationSha256);
    public sealed record RevocationReview(string Scope,string[] ExcludedAuthoritySha256,string[] RequiredRevokedSubjects);
    public sealed record ProfileEndpoint(string Address,ushort Port,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? ServerCertificateSha256=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string[]? AdditionalServerCertificateSha256=null);
    public sealed record ProfileClientAuthority(string IssuerSha256, string IssuerDerBase64, string RevocationListUrl);
    // Property order and null handling match Kermaria.Agent.L3ActiveProfile and
    // InstalledPolicy.Hash. This is a wire DTO; the client remains authoritative.
    public sealed record ActiveProfile(string Id,string DisplayName,string LocalMac,string PeerMac,string LocalIp,string PeerIp,
        uint Port,ushort Vlan,ulong Revision,string AdapterName,string TransportLocalIp,string TransportRemoteIp,
        ushort TransportRemotePort,string ServerName,string Organization,string Hub,string RootSha256,string ClientSha256,
        string? DeploymentScope=null,string? NetworkAccessEndpoint=null,string[]? DnsServers=null,string? WindowsAuthenticationEndpoint=null,
        bool AutomaticTransportBinding=false,[property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] ProfileEndpoint[]? TlsEndpoints=null,
        string Protocol="kermaria",string? LabAuthorization=null,[property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] object? HttpProxy=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] Uri? WssEndpoint=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? TlsServerCertificateSha256=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? Authentication=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? TrustedRootDerBase64=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingDefault)] bool EthernetDhcp=false,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? RevocationListUrl=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] ProfileClientAuthority? ClientCertificateAuthority=null,
        [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? PasswordNetworkGrantSigningSpki=null);
    sealed record Pending(string Actor,string RequestSha256,string ConfirmationSha256,DateTimeOffset Expires,string? CliSha256=null);
    sealed record PendingProfile(string Actor,string Digest,string ProfileId,string ProfileSha256,byte[] Document,ProfileInput Input,DateTimeOffset Expires);
    sealed record AuthorityCatalog(string Version,string OrganizationId,string AuthorityId,string CreatedBy);
    sealed record TrustRegistration(string Version,TrustSelection Selection,string Actor,DateTimeOffset RegisteredAt);
    sealed record AuthorityState(string AuthorityId,string OrganizationId,string IssuerPath,string PublicKeyPath,string? PublicKeySha256,
        object? LatestPublication,object? IndependentTrust,string TrustState,bool EnginePreparationReady);
    sealed record PlacementPlan(string HistoryPath,string TrustReviewPath,string CheckpointReviewPath,string TrustPath,string CheckpointPath,
        string TrustSha256,string CheckpointSha256,string ProfileSha256,string PolicySha256,byte[] TrustBytes,byte[] CheckpointBytes);
    static readonly ConcurrentDictionary<string,Pending> PendingReviews=new();
    static readonly ConcurrentDictionary<string,PendingProfile> ProfileReviews=new();
    static readonly ConcurrentDictionary<string,Pending> TrustReviews=new();
    static readonly ConcurrentDictionary<string,Pending> PlacementReviews=new();
    static readonly JsonSerializerOptions InputJson=new(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true};
    static readonly JsonSerializerOptions CliJson=new(){PropertyNamingPolicy=JsonNamingPolicy.SnakeCaseLower};
    static readonly JsonSerializerOptions PolicyJson=new(CliJson){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true};
    static string Hash(byte[] data)=>Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    static string FreshReview(string domain,string digest)=>Hash(Encoding.UTF8.GetBytes(domain+"\0"+digest+"\0"+Convert.ToHexString(RandomNumberGenerator.GetBytes(32))));
    sealed record PublicCertificate(string Sha256,string Subject,DateTime NotAfter,bool CertificateAuthority);
    static (PublicCertificate Metadata,byte[] Der) ReadCertificate(string path)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\"))throw new InvalidDataException("local public certificate required");
        StorageSecurity.Verify(path,false);
        using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(f.Length is <1 or >65536)throw new InvalidDataException("invalid certificate length");
        byte[] raw=new byte[(int)f.Length];f.ReadExactly(raw);
        return ParseCertificate(raw);
    }
    static (PublicCertificate Metadata,byte[] Der) ParseCertificate(byte[] raw)
    {
        if(raw.Length is <1 or >65536)throw new InvalidDataException("invalid certificate length");
        X509Certificate2 loaded;
        try{loaded=X509CertificateLoader.LoadCertificate(raw);}catch(CryptographicException){throw new InvalidDataException("public DER certificate required");}
        using var cert=loaded;
        if(!cert.RawData.AsSpan().SequenceEqual(raw)||cert.NotBefore.ToUniversalTime()>DateTime.UtcNow||cert.NotAfter.ToUniversalTime()<=DateTime.UtcNow)throw new InvalidDataException("current DER certificate required");
        return (new(Convert.ToHexString(SHA256.HashData(raw)),cert.Subject,cert.NotAfter.ToUniversalTime(),cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(e=>e.CertificateAuthority)),raw);
    }
    static (PublicCertificate? Metadata,byte[] Der) ChooseCertificate(string? path,string? encoded,bool required)
    {
        if((path is null)==(encoded is null)) {
            if(!required&&path is null)return (null,Array.Empty<byte>());
            throw new InvalidDataException("select exactly one certificate source");
        }
        if(path is not null)return ReadCertificate(path);
        if(encoded!.Length is <4 or >87384)throw new InvalidDataException("invalid public certificate size");
        try{return ParseCertificate(Convert.FromBase64String(encoded));}catch(FormatException){throw new InvalidDataException("invalid certificate encoding");}
    }
    static bool Id(string? value)=>value is {Length:>0 and <=64}&&value.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_');
    static string[]? AdditionalPins(string[]? encoded,string basePin,string rootPin,string? clientPin)
    {
        if(encoded is null)return null;
        if(encoded.Length is <1 or >3)throw new InvalidDataException("one to three additional server certificates required");
        var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase){basePin,rootPin};
        if(clientPin is not null)seen.Add(clientPin);
        var pins=new List<string>(encoded.Length);
        foreach(var value in encoded)
        {
            if(value is null||value.Length is <4 or >10924)throw new InvalidDataException("invalid public certificate size");
            var (certificate,der)=ChooseCertificate(null,value,true);
            if(certificate is null||der.Length>8192||certificate.CertificateAuthority||!seen.Add(certificate.Sha256))
                throw new InvalidDataException("distinct bounded server leaf certificates required");
            pins.Add(certificate.Sha256);
        }
        return pins.ToArray();
    }
    static bool Text(string? value,int max)=>!string.IsNullOrWhiteSpace(value)&&value==value.Trim()&&value.Length<=max&&!value.Any(char.IsControl);
    static IPAddress Ip(string value)
    {
        if(!IPAddress.TryParse(value,out var ip)||ip.AddressFamily!=AddressFamily.InterNetwork||ip.ToString()!=value||IPAddress.IsLoopback(ip)||ip.Equals(IPAddress.Any)||ip.GetAddressBytes()[0]>=224)throw new InvalidDataException("canonical unicast IPv4 required");
        return ip;
    }
    static void Pair(string local,string peer)
    {
        byte[] a=Ip(local).GetAddressBytes(),b=Ip(peer).GetAddressBytes();
        static bool Private(byte[] x)=>x[0]==10||(x[0]==172&&x[1] is >=16 and <=31)||(x[0]==192&&x[1]==168);
        if(!Private(a)||!Private(b)||!a.AsSpan(0,3).SequenceEqual(b.AsSpan(0,3))||(a[3]&0xfc)!=(b[3]&0xfc)||(a[3]&3) is 0 or 3||(b[3]&3) is 0 or 3||a.AsSpan().SequenceEqual(b))throw new InvalidDataException("explicit private /30 pair required");
    }
    static bool Mac(string? value)=>value is {Length:12}&&value.All(Uri.IsHexDigit)&&value!="000000000000"&&(Convert.FromHexString(value)[0]&1)==0;
    public static void ValidateProfileAddressing(ProfileInput input)
    {
        if(input.EthernetDhcp)
        {
            if(input.PeerMac!=""||input.LocalIp!=""||input.PeerIp!="")
                throw new InvalidDataException("Ethernet DHCP requires empty routed address fields");
            return;
        }
        if(!Mac(input.PeerMac)||string.Equals(input.LocalMac,input.PeerMac,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("distinct unicast MAC addresses required");
        Pair(input.LocalIp,input.PeerIp);
    }

    static (ActiveProfile Profile,PublicCertificate Root,PublicCertificate Server,PublicCertificate? Client) BuildProfile(ProfileInput input)
    {
        if(!Text(input.DisplayName,100)||!Id(input.Organization)||!Id(input.Hub)||!Id(input.DeploymentScope)||input.DeploymentScope=="LAB_ONLY"||!Text(input.AdapterName,127)||
            !Text(input.ServerName,253)||Uri.CheckHostName(input.ServerName)!=UriHostNameType.Dns||input.Port==0||input.Vlan is <1 or >4094||input.Revision==0||input.TransportRemotePort==0||
            input.Authentication is not ("DirectoryPassword" or "CommercialCertificate")||
            (input.Authentication=="CommercialCertificate"&&input.ClientCertificatePath is null&&input.ClientCertificateDerBase64 is null)||
            !Mac(input.LocalMac))throw new InvalidDataException("invalid profile fields");
        ValidateProfileAddressing(input);
        if(!input.AutomaticTransportBinding||input.TransportLocalIp!="0.0.0.0")_=Ip(input.TransportLocalIp);
        _=Ip(input.TransportRemoteIp);
        var rootSelection=ChooseCertificate(input.RootCertificatePath,input.RootCertificateDerBase64,true);
        var root=rootSelection.Metadata??throw new InvalidDataException();
        string? embeddedRoot=input.EmbedRoot?Convert.ToBase64String(rootSelection.Der):null;
        if(embeddedRoot is {Length:>16384})throw new InvalidDataException("embedded root exceeds the client certificate limit");
        var server=ChooseCertificate(input.ServerCertificatePath,input.ServerCertificateDerBase64,true).Metadata??throw new InvalidDataException();
        var clientSelection=ChooseCertificate(input.ClientCertificatePath,input.ClientCertificateDerBase64,false);
        var client=clientSelection.Metadata;
        if(!root.CertificateAuthority||server.CertificateAuthority||(client is not null&&(client.CertificateAuthority||clientSelection.Der.Length>8192))||root.Sha256==server.Sha256)throw new InvalidDataException("distinct root and bounded leaf certificates required");
        var endpoints=new List<ProfileEndpoint>{new(input.TransportRemoteIp,input.TransportRemotePort,
            AdditionalServerCertificateSha256:AdditionalPins(input.AdditionalServerCertificateDerBase64,server.Sha256,root.Sha256,client?.Sha256))};
        var seen=new HashSet<(string,ushort)>{(input.TransportRemoteIp,input.TransportRemotePort)};
        if(input.TlsFallbacks is { } fallbacks)
        {
            if(fallbacks.Length is <1 or >7)throw new InvalidDataException("one to seven fallback endpoints required");
            foreach(var fallback in fallbacks)
            {
                if(fallback is null||fallback.Port==0)throw new InvalidDataException("invalid fallback endpoint");
                _=Ip(fallback.Address);
                if(!seen.Add((fallback.Address,fallback.Port)))throw new InvalidDataException("duplicate TLS endpoint");
                var certificate=ChooseCertificate(null,fallback.ServerCertificateDerBase64,false).Metadata;
                if(certificate is not null&&(certificate.CertificateAuthority||certificate.Sha256==root.Sha256))throw new InvalidDataException("distinct root and leaf certificates required");
                endpoints.Add(new(fallback.Address,fallback.Port,certificate?.Sha256,
                    AdditionalPins(fallback.AdditionalServerCertificateDerBase64,certificate?.Sha256??server.Sha256,root.Sha256,client?.Sha256)));
            }
        }
        string clientSha=client?.Sha256??"";
        var profile=new ActiveProfile(Guid.NewGuid().ToString("N"),input.DisplayName,input.LocalMac,input.PeerMac,input.LocalIp,input.PeerIp,
            input.Port,input.Vlan,input.Revision,input.AdapterName,input.TransportLocalIp,input.TransportRemoteIp,input.TransportRemotePort,
            input.ServerName,input.Organization,input.Hub,root.Sha256,clientSha,DeploymentScope:input.DeploymentScope,
            AutomaticTransportBinding:input.AutomaticTransportBinding,TlsEndpoints:endpoints.ToArray(),
            TlsServerCertificateSha256:server.Sha256,Authentication:input.Authentication,
            TrustedRootDerBase64:embeddedRoot,EthernetDhcp:input.EthernetDhcp);
        return (profile,root,server,client);
    }
    static string Session(HttpContext ctx,string actor)
    {
        string secret=ctx.Request.Cookies["kermaria_admin"]??ctx.Request.Headers.Authorization.ToString();
        if(string.IsNullOrWhiteSpace(actor)||string.IsNullOrWhiteSpace(secret))throw new InvalidDataException("authenticated session required");
        return Hash(Encoding.UTF8.GetBytes(actor+"\0"+secret));
    }
    static async Task<T> Read<T>(HttpContext ctx)
    {
        if(!ctx.Request.HasJsonContentType()||ctx.Request.ContentLength is null or <1 or >1048576)throw new InvalidDataException("bounded request required");
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);timeout.CancelAfter(TimeSpan.FromSeconds(10));
        using var buffer=new MemoryStream();byte[] chunk=new byte[8192];int n;
        while((n=await ctx.Request.Body.ReadAsync(chunk,timeout.Token))!=0){if(buffer.Length+n>1048576)throw new InvalidDataException("request too large");buffer.Write(chunk,0,n);}
        using var doc=JsonDocument.Parse(buffer.ToArray());ConfigurationStore.Unique(doc.RootElement);
        return doc.Deserialize<T>(InputJson)??throw new InvalidDataException("request required");
    }
    static void Within(string root,string? path)
    {
        if(string.IsNullOrWhiteSpace(path)||!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\"))throw new InvalidDataException("local authority path required");
        string full=Path.GetFullPath(path),prefix=Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar)+Path.DirectorySeparatorChar;
        if(!full.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("authority path outside configured root");
        string parent=Path.GetDirectoryName(full)??throw new InvalidDataException("authority parent required");
        StorageSecurity.Verify(parent,false);
        if(File.Exists(full))StorageSecurity.Verify(full,false);
    }
    static byte[] PublicFile(string path,int maximum)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\"))throw new InvalidDataException("local public file required");
        StorageSecurity.Verify(path,false);
        using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(f.Length is <1||f.Length>maximum)throw new InvalidDataException("bounded public file required");
        byte[] bytes=new byte[(int)f.Length];f.ReadExactly(bytes);return bytes;
    }
    static string AuthorityDirectory(string root,string authorityId)
    {
        if(!Id(authorityId))throw new InvalidDataException("authority identifier required");
        return Path.Combine(root,"authorities",authorityId);
    }
    static AuthorityCatalog Catalog(string root,string authorityId)
    {
        string path=Path.Combine(AuthorityDirectory(root,authorityId),"authority.json");
        byte[] bytes=PublicFile(path,8192);using var doc=JsonDocument.Parse(bytes);ConfigurationStore.Unique(doc.RootElement);
        var data=doc.Deserialize<AuthorityCatalog>(InputJson)??throw new InvalidDataException();
        if(data.Version!="kermaria-authority-catalog-v1"||data.AuthorityId!=authorityId||!Id(data.OrganizationId)||!Id(data.AuthorityId))throw new InvalidDataException("invalid authority catalog");
        return data;
    }
    // Custody storage is deliberately narrower than the machine-owned catalog.
    static void CustodianStorage(string path,bool directory,bool create)
    {
        if(!OperatingSystem.IsWindows())throw new InvalidDataException("Windows custodian storage required");
        using var identity=WindowsIdentity.GetCurrent();
        var current=identity.User??throw new InvalidDataException("Custodian identity unavailable");
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        bool exists=directory?Directory.Exists(path):File.Exists(path);
        if(!exists&&create){
            if(directory){
                var security=new DirectorySecurity();security.SetOwner(current);security.SetAccessRuleProtection(true,false);
                foreach(var sid in new[]{current,system}.Distinct())security.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
                new DirectoryInfo(path).Create(security);
            }else{
                var security=new FileSecurity();security.SetOwner(current);security.SetAccessRuleProtection(true,false);
                foreach(var sid in new[]{current,system}.Distinct())security.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,AccessControlType.Allow));
                using var file=new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,security);file.Flush(true);
            }
        }
        try{
            StorageSecurity.Verify(path,false);
            var attributes=File.GetAttributes(path);
            if((attributes&FileAttributes.ReparsePoint)!=0||((attributes&FileAttributes.Directory)!=0)!=directory)throw new InvalidDataException();
            FileSystemSecurity security=directory?new DirectoryInfo(path).GetAccessControl():new FileInfo(path).GetAccessControl();
            var descriptor=new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(),0);
            if(descriptor.Owner!=current||descriptor.DiscretionaryAcl is null||directory&&(descriptor.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new InvalidDataException();
            foreach(GenericAce ace in descriptor.DiscretionaryAcl){
                if(ace is not CommonAce entry||entry.AceType!=AceType.AccessAllowed||entry.IsCallback||entry.SecurityIdentifier!=current&&entry.SecurityIdentifier!=system)throw new InvalidDataException();
            }
        }catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException){throw new InvalidDataException("Unsafe custodian storage; existing ownership or ACL requires explicit administrative review, no automatic migration: "+path,e);}
    }
    static string AuthorityIssuerPath(string dir)
    {
        string legacy=Path.Combine(dir,"issuer.dpapi"),fresh=Path.Combine(dir,"custody","issuer.dpapi");
        if(File.Exists(legacy)&&File.Exists(fresh))throw new InvalidDataException("Ambiguous legacy and custody issuers; no automatic migration");
        return File.Exists(legacy)?legacy:fresh;
    }
    static string PublicationDirectory(string dir)=>Path.Combine(Path.GetDirectoryName(AuthorityIssuerPath(dir))!,"publications");
    static string EnsureAuthorityBinding(string root,Approval a,string issuer,string publicKey,bool allowLegacy)
    {
        string rootFull=Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
        string keyDir=Path.GetDirectoryName(Path.GetFullPath(publicKey))??throw new InvalidDataException();
        string dir=string.Equals(keyDir,rootFull,StringComparison.OrdinalIgnoreCase)?rootFull:Path.GetFullPath(AuthorityDirectory(root,a.AuthorityId));
        if(!string.Equals(keyDir,dir,StringComparison.OrdinalIgnoreCase)||!string.Equals(Path.GetFileName(publicKey),"issuer.pub",StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("authority public key path mismatch");
        if(dir==rootFull){
            if(!allowLegacy)throw new InvalidDataException("new issuer requires an isolated authority catalog");
            if(!string.Equals(Path.GetFullPath(issuer),Path.Combine(dir,"issuer.dpapi"),StringComparison.OrdinalIgnoreCase)||!File.Exists(issuer))throw new InvalidDataException("legacy issuer required");
        }else{
            var catalog=Catalog(root,a.AuthorityId);
            if(catalog.OrganizationId!=a.OrganizationId||!string.Equals(Path.GetFullPath(issuer),AuthorityIssuerPath(dir),StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("authority organization or issuer path mismatch");
        }
        CustodianStorage(Path.GetDirectoryName(Path.GetFullPath(issuer))!,true,false);
        if(File.Exists(issuer))CustodianStorage(issuer,false,false);
        string publications=PublicationDirectory(dir);CustodianStorage(publications,true,false);
        CustodianStorage(Path.Combine(publications,"issuer.lock"),false,false);
        return dir;
    }
    static JsonElement ReadUniqueJson(byte[] bytes)
    {
        using var doc=JsonDocument.Parse(bytes);ConfigurationStore.Unique(doc.RootElement);return doc.RootElement.Clone();
    }
    static byte[] JsonOctets(JsonElement value,int max)
    {
        if(value.ValueKind!=JsonValueKind.Array||value.GetArrayLength() is 0||value.GetArrayLength()>max)throw new InvalidDataException("invalid public octets");
        return value.EnumerateArray().Select(x=>x.GetByte()).ToArray();
    }
    static string[] DigestList(JsonElement value)
    {
        if(value.ValueKind!=JsonValueKind.Array||value.GetArrayLength()>256)throw new InvalidDataException("invalid owner constraint list");
        string[] hashes=value.EnumerateArray().Select(x=>x.GetString()??throw new InvalidDataException()).ToArray();
        if(hashes.Any(s=>s.Length!=64||!s.All(ch=>char.IsAsciiDigit(ch)||ch is >= 'a' and <= 'f'))||hashes.Distinct(StringComparer.Ordinal).Count()!=hashes.Length)throw new InvalidDataException("invalid owner constraint");
        return hashes;
    }
    static void CheckPublicationArtifacts(byte[] document,byte[] signature,byte[] signedDocument,byte[] signedSignature)
    {
        if(!CryptographicOperations.FixedTimeEquals(document,signedDocument)||!CryptographicOperations.FixedTimeEquals(signature,signedSignature))throw new InvalidDataException("publication files do not match signed statement");
    }
    static (JsonElement Checkpoint,string PublicSha256) CheckTrust(string root,TrustSelection selection)
    {
        var catalog=Catalog(root,selection.AuthorityId);
        if(!selection.IndependentProvisioningConfirmed||catalog.OrganizationId!=selection.OrganizationId)throw new InvalidDataException("explicit independent trust review required");
        if(!Path.IsPathFullyQualified(selection.TrustPath)||!Path.IsPathFullyQualified(selection.CheckpointPath)||selection.TrustPath.StartsWith(@"\\")||selection.CheckpointPath.StartsWith(@"\\"))throw new InvalidDataException("local absolute trust paths required");
        string trust=Path.GetFullPath(selection.TrustPath),checkpoint=Path.GetFullPath(selection.CheckpointPath);
        string publications=Path.GetFullPath(PublicationDirectory(AuthorityDirectory(root,selection.AuthorityId))).TrimEnd(Path.DirectorySeparatorChar)+Path.DirectorySeparatorChar;
        if(trust.StartsWith(publications,StringComparison.OrdinalIgnoreCase)||checkpoint.StartsWith(publications,StringComparison.OrdinalIgnoreCase)||
            string.Equals(Path.GetDirectoryName(trust),Path.GetDirectoryName(checkpoint),StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("independent trust and checkpoint locations required");
        byte[] trustBytes=PublicFile(trust,65536),floorBytes=PublicFile(checkpoint,65536);
        if(Hash(trustBytes)!=selection.TrustSha256||Hash(floorBytes)!=selection.CheckpointSha256)throw new InvalidDataException("independent trust pin mismatch");
        var anchor=ReadUniqueJson(trustBytes);var floor=ReadUniqueJson(floorBytes);
        if(anchor.GetProperty("authority_id").GetString()!=selection.AuthorityId||anchor.GetProperty("organization_id").GetString()!=selection.OrganizationId||anchor.GetProperty("version").GetInt32()!=2||
            anchor.GetProperty("mode").GetString()!="PRODUCTION_NEW_INSTALLATION"||floor.GetProperty("revision").GetUInt64()==0)throw new InvalidDataException("trust identity mismatch");
        _=DigestList(anchor.GetProperty("excluded_authority_sha256"));_=DigestList(anchor.GetProperty("required_revoked_subjects"));
        string publicationHash=floor.GetProperty("publication_sha256").GetString()??"";
        if(publicationHash.Length!=64||!publicationHash.All(c=>char.IsAsciiDigit(c)||c is >= 'a' and <= 'f'))throw new InvalidDataException("invalid checkpoint");
        byte[] key=PublicFile(Path.Combine(AuthorityDirectory(root,selection.AuthorityId),"issuer.pub"),32);
        if(key.Length!=32||!CryptographicOperations.FixedTimeEquals(key,JsonOctets(anchor.GetProperty("issuer_public_key"),32)))throw new InvalidDataException("issuer key mismatch");
        return (floor,Hash(key));
    }
    static object? LatestPublication(string dir,string organization,string authority)
    {
        string publications=PublicationDirectory(dir);
        if(!Directory.Exists(publications))return null;
        StorageSecurity.Verify(publications,false);
        var files=Directory.EnumerateFiles(publications,"*.json").Take(1025).ToArray();
        if(files.Length>1024)throw new InvalidDataException("publication inventory too large");
        var revisions=files.Select(p=>(Path:p,Name:Path.GetFileName(p)))
            .Where(x=>(x.Name.Length==authority.Length+35&&x.Name.StartsWith(authority+"-revision-",StringComparison.Ordinal)&&x.Name.EndsWith(".json",StringComparison.Ordinal)&&x.Name.AsSpan(authority.Length+10,20).ToString().All(char.IsAsciiDigit))||
                (x.Name.Length==34&&x.Name.StartsWith("revision-",StringComparison.Ordinal)&&x.Name.EndsWith(".json",StringComparison.Ordinal)&&x.Name.AsSpan(9,20).ToString().All(char.IsAsciiDigit)))
            .OrderByDescending(x=>x.Name[^25..^5],StringComparer.Ordinal).ToArray();
        if(revisions.Length==0)return null;
        if(revisions.Length>1&&revisions[0].Name[^25..^5]==revisions[1].Name[^25..^5])throw new InvalidDataException("ambiguous publication revision");
        string historyPath=revisions[0].Path,stem=Path.Combine(publications,revisions[0].Name[..^5]);
        byte[] history=PublicFile(historyPath,16*1024*1024);var h=ReadUniqueJson(history);
        if(h.ValueKind!=JsonValueKind.Array||h.GetArrayLength() is <1 or >256)throw new InvalidDataException("invalid public history");
        var last=h[h.GetArrayLength()-1];byte[] statementBytes=JsonOctets(last.GetProperty("document"),8*1024*1024);
        var statement=ReadUniqueJson(statementBytes);
        if(statement.GetProperty("organization_id").GetString()!=organization||statement.GetProperty("authority_id").GetString()!=authority)throw new InvalidDataException("publication identity mismatch");
        ulong revision=statement.GetProperty("revision").GetUInt64();
        if(revisions[0].Name!=$"{authority}-revision-{revision:00000000000000000000}.json"&&revisions[0].Name!=$"revision-{revision:00000000000000000000}.json")throw new InvalidDataException("publication revision mismatch");
        var policyBytes=JsonOctets(statement.GetProperty("policy_document"),1048576);var raw=ReadUniqueJson(policyBytes);
        byte[] signatureBytes=JsonOctets(statement.GetProperty("policy_signature"),4096);
        string documentPath=stem+".policy",signaturePath=stem+".signature";
        byte[] documentFile=PublicFile(documentPath,1048576),signatureFile=PublicFile(signaturePath,4096);
        CheckPublicationArtifacts(documentFile,signatureFile,policyBytes,signatureBytes);
        Policy? policy=null;bool supported=false;
        try {policy=raw.Deserialize<Policy>(PolicyJson);supported=policy is not null;}
        catch(JsonException){} // Never drop unknown grants or fields silently.
        string trustPath=stem+".trust-review.json",checkpointPath=stem+".checkpoint-review.json";
        byte[] trust=PublicFile(trustPath,65536),checkpoint=PublicFile(checkpointPath,65536);
        return new{historyPath,historySha256=Hash(history),documentPath,signaturePath,signatureSha256=Hash(signatureFile),artifactIntegrityVerified=true,revision,policy,policyAvailable=supported,policySha256=Hash(policyBytes),
            profileSha256=statement.GetProperty("profile_sha256").GetString(),profileSha256Meaning="authority_deployment_binding",expiresAt=statement.GetProperty("expires_at").GetUInt64(),
            trustReviewPath=trustPath,trustReviewSha256=Hash(trust),checkpointReviewPath=checkpointPath,checkpointReviewSha256=Hash(checkpoint),chainVerified=false};
    }
    static string RegisteredHistoryPath(string root, TrustSelection selection, ulong revision)
    {
        string dir=PublicationDirectory(AuthorityDirectory(root,selection.AuthorityId));
        string history=Path.Combine(dir,$"{selection.AuthorityId}-revision-{revision:00000000000000000000}.json");
        string legacy=Path.Combine(dir,$"revision-{revision:00000000000000000000}.json");
        if(File.Exists(history)&&File.Exists(legacy))throw new InvalidDataException("ambiguous publication revision");
        return File.Exists(history) ? history : legacy;
    }
    internal sealed record ConfirmedPublicationHead(ulong Revision, string PolicySha256, string TrustSha256,
        string PublicationSha256, bool TargetArtifactsExist);

    internal static ConfirmedPublicationHead ReadConfirmedPublicationHead(string engineRoot, string organization, string authority, ulong targetRevision)
    {
        string root = Path.Combine(engineRoot, "policy-authority");
        if (Catalog(root, authority).OrganizationId != organization) throw new InvalidDataException("Authority scope changed");
        string directory = AuthorityDirectory(root, authority);
        string publications = PublicationDirectory(directory);
        string lockPath = Path.Combine(publications, "issuer.lock");
        StorageSecurity.Verify(lockPath, false);
        using var held = new FileStream(lockPath, FileMode.Open, FileAccess.Read, FileShare.None);
        var latest = JsonSerializer.SerializeToElement(LatestPublication(directory, organization, authority) ??
            throw new InvalidDataException("Current publication unavailable"));
        string checkpointPath = latest.GetProperty("checkpointReviewPath").GetString()!;
        byte[] bytes = PublicFile(checkpointPath, 65536);
        var checkpoint = ReadUniqueJson(bytes).Deserialize<Checkpoint>(CliJson) ?? throw new InvalidDataException("Checkpoint unavailable");
        ulong revision = latest.GetProperty("revision").GetUInt64();
        if (checkpoint.Revision != revision || !IsPolicyDigest(checkpoint.PublicationSha256) ||
            Hash(bytes) != latest.GetProperty("checkpointReviewSha256").GetString())
            throw new InvalidDataException("Publication checkpoint changed");
        string revisionName = $"revision-{targetRevision:00000000000000000000}";
        bool artifacts = Directory.EnumerateFileSystemEntries(publications).Any(path =>
            Path.GetFileName(path).StartsWith(authority + "-" + revisionName + ".", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(path).StartsWith(revisionName + ".", StringComparison.OrdinalIgnoreCase));
        return new(revision, latest.GetProperty("policySha256").GetString()!, latest.GetProperty("trustReviewSha256").GetString()!,
            checkpoint.PublicationSha256, artifacts);
    }
    static async Task<bool> VerifyIndependent(string root,TrustSelection selection,Func<byte[],CancellationToken,Task<byte[]>> runner,CancellationToken stop)
    {
        var (floor,_)=CheckTrust(root,selection);ulong revision=floor.GetProperty("revision").GetUInt64();
        string history = RegisteredHistoryPath(root, selection, revision);
        var entries=ReadUniqueJson(PublicFile(history,16*1024*1024));
        if(entries.ValueKind!=JsonValueKind.Array||entries.GetArrayLength() is <1 or >256)throw new InvalidDataException("invalid history");
        var statement=ReadUniqueJson(JsonOctets(entries[entries.GetArrayLength()-1].GetProperty("document"),8*1024*1024));
        string profile=statement.GetProperty("profile_sha256").GetString()??throw new InvalidDataException();
        var files=new{history,trust_anchor=selection.TrustPath,trust_anchor_sha256=selection.TrustSha256,checkpoint=selection.CheckpointPath,profile_sha256=profile};
        ulong expiresAt=statement.GetProperty("expires_at").GetUInt64();
        bool expired=expiresAt<=(ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        byte[] response=await runner(JsonSerializer.SerializeToUtf8Bytes(new{action=expired?"verify_expired_publication":"verify_publication",files},CliJson),stop);
        var result=ReadUniqueJson(response);
        if(!result.GetProperty("verified").GetBoolean()||result.GetProperty("revision").GetUInt64()!=revision||result.GetProperty("organizationId").GetString()!=selection.OrganizationId||result.GetProperty("authorityId").GetString()!=selection.AuthorityId||
            result.GetProperty("policySha256").GetString()!=Hash(JsonOctets(statement.GetProperty("policy_document"),1048576))||
            (expired&&result.GetProperty("expiresAt").GetUInt64()!=expiresAt))throw new InvalidDataException("independent verification failed");
        return expired;
    }

    static async Task<IResult> ReadRegisteredPublicationAudit(string root, string authorityId,
        Func<byte[], CancellationToken, Task<byte[]>> runner, CancellationToken stop)
    {
        if (!Id(authorityId)) return Results.BadRequest(new { error = "invalid_authority" });
        var catalog = Catalog(root, authorityId);
        string directory = AuthorityDirectory(root, authorityId);
        string lockPath = Path.Combine(PublicationDirectory(directory), "issuer.lock");
        StorageSecurity.Verify(lockPath, false);
        using var publisher = new FileStream(lockPath, FileMode.Open, FileAccess.Read, FileShare.None);
        var registration = LatestRegistration(directory);
        if (registration is null ||
            registration.Version != "kermaria-independent-trust-registration-v1" ||
            registration.Selection.AuthorityId != authorityId || registration.Selection.OrganizationId != catalog.OrganizationId)
            return Results.Conflict(new { error = "policy_audit_trust_unavailable" });

        var (floor, _) = CheckTrust(root, registration.Selection);
        ulong revision = floor.GetProperty("revision").GetUInt64();
        string history = RegisteredHistoryPath(root, registration.Selection, revision);
        byte[] snapshot = PublicFile(history, 16 * 1024 * 1024);
        bool expired = await VerifyIndependent(root, registration.Selection, runner, stop);
        if (!snapshot.AsSpan().SequenceEqual(PublicFile(history, 16 * 1024 * 1024)))
            return Results.Conflict(new { error = "policy_audit_history_changed" });
        var entries = ReadUniqueJson(snapshot);
        var publications = entries.EnumerateArray().Select(entry =>
        {
            var statement = ReadUniqueJson(JsonOctets(entry.GetProperty("document"), 8 * 1024 * 1024));
            return new
            {
                revision = statement.GetProperty("revision").GetUInt64().ToString(System.Globalization.CultureInfo.InvariantCulture),
                issuedAt = statement.GetProperty("issued_at").GetUInt64(),
                expiresAt = statement.GetProperty("expires_at").GetUInt64(),
                owner = statement.GetProperty("owner").GetString(),
                custodian = statement.GetProperty("custodian").GetString(),
                policySha256 = Hash(JsonOctets(statement.GetProperty("policy_document"), 1048576)),
            };
        }).Reverse().ToArray();
        return Results.Ok(new { organizationId = catalog.OrganizationId, authorityId, chainVerified = true, expired, publications });
    }
    static async Task<PlacementPlan> PlanPlacement(string root,PlaceTrustRequest request,Func<byte[],CancellationToken,Task<byte[]>> runner,CancellationToken stop)
    {
        if(!request.AcceptSameMachineCustody||request.Revision==0)throw new InvalidDataException("explicit same-machine custody review required");
        var catalog=Catalog(root,request.AuthorityId);if(catalog.OrganizationId!=request.OrganizationId)throw new InvalidDataException("authority organization mismatch");
        string dir=AuthorityDirectory(root,request.AuthorityId);string publicationLock=Path.Combine(PublicationDirectory(dir),"issuer.lock");StorageSecurity.Verify(publicationLock,false);
        using var heldLock=new FileStream(publicationLock,FileMode.Open,FileAccess.Read,FileShare.None);
        object latest=LatestPublication(dir,request.OrganizationId,request.AuthorityId)??throw new InvalidDataException("publication unavailable");
        var state=JsonSerializer.SerializeToElement(latest);
        if(state.GetProperty("revision").GetUInt64()!=request.Revision||!state.GetProperty("artifactIntegrityVerified").GetBoolean())throw new InvalidDataException("latest publication changed");
        string policySha=state.GetProperty("policySha256").GetString()??throw new InvalidDataException();
        if(request.ExpectedPolicySha256 is not null&&request.ExpectedPolicySha256!=policySha)throw new InvalidDataException("reviewed publication changed");
        string history=state.GetProperty("historyPath").GetString()??throw new InvalidDataException();
        string trustReview=state.GetProperty("trustReviewPath").GetString()??throw new InvalidDataException();
        string checkpointReview=state.GetProperty("checkpointReviewPath").GetString()??throw new InvalidDataException();
        string profile=state.GetProperty("profileSha256").GetString()??throw new InvalidDataException();
        byte[] trust=PublicFile(trustReview,65536),checkpoint=PublicFile(checkpointReview,65536);
        string trustSha=Hash(trust),checkpointSha=Hash(checkpoint);
        if(request.ExpectedTrustSha256 is not null&&request.ExpectedTrustSha256!=trustSha)throw new InvalidDataException("reviewed trust anchor changed");
        var files=new{history,trust_anchor=trustReview,trust_anchor_sha256=trustSha,checkpoint=checkpointReview,profile_sha256=profile};
        var verified=ReadUniqueJson(await runner(JsonSerializer.SerializeToUtf8Bytes(new{action="verify_publication",files},CliJson),stop));
        if(!verified.GetProperty("verified").GetBoolean()||verified.GetProperty("revision").GetUInt64()!=request.Revision||
            verified.GetProperty("organizationId").GetString()!=request.OrganizationId||verified.GetProperty("authorityId").GetString()!=request.AuthorityId||
            verified.GetProperty("policySha256").GetString()!=policySha)throw new InvalidDataException("publication signature validation failed");
        string targetTrust=Path.Combine(root,"independent-anchors",request.AuthorityId,trustSha+".json");
        string targetCheckpoint=Path.Combine(root,"independent-checkpoints",request.AuthorityId,$"{request.Revision:00000000000000000000}-{checkpointSha}.json");
        return new(history,trustReview,checkpointReview,targetTrust,targetCheckpoint,trustSha,checkpointSha,profile,policySha,trust,checkpoint);
    }
    internal sealed record IndexedPublication(byte[] History, ulong Revision, string PublicationSha256, string PolicySha256);

    // Verify the candidate against the pinned anchor and prove that the exact
    // current checkpoint is an ancestor before exposing its immutable history.
    internal static async Task<IndexedPublication> ResolveIndexedPublication(
        string root, string organization, string authority, ulong revision, string policySha256,
        string anchorPath, string anchorSha256, string profileSha256, string checkpointPath,
        byte[] checkpointBytes, string scratchDirectory,
        Func<byte[],CancellationToken,Task<byte[]>> runner, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var request = new PlaceTrustRequest(organization, authority, revision, true, policySha256, anchorSha256);
        string dir = AuthorityDirectory(root, authority);
        var before = JsonSerializer.SerializeToElement(LatestPublication(dir, organization, authority) ?? throw new InvalidDataException("publication unavailable"));
        string historyPath = before.GetProperty("historyPath").GetString() ?? throw new InvalidDataException();
        byte[] historyBytes = PublicFile(historyPath, 16 * 1024 * 1024);
        if (Hash(historyBytes) != before.GetProperty("historySha256").GetString()) throw new InvalidDataException("publication changed");
        var plan = await PlanPlacement(root, request, runner, stop);
        if (plan.HistoryPath != historyPath || Hash(PublicFile(historyPath, 16 * 1024 * 1024)) != Hash(historyBytes) ||
            plan.ProfileSha256 != profileSha256 || plan.TrustSha256 != anchorSha256 ||
            !CryptographicOperations.FixedTimeEquals(plan.TrustBytes, PublicFile(anchorPath, 65536)))
            throw new InvalidDataException("configured authority differs from verified publication");
        var current = ReadUniqueJson(checkpointBytes);
        ulong currentRevision = current.GetProperty("revision").GetUInt64();
        string currentHash = current.GetProperty("publication_sha256").GetString() ?? "";
        var target = ReadUniqueJson(plan.CheckpointBytes);
        string targetHash = target.GetProperty("publication_sha256").GetString() ?? "";
        if (currentRevision == 0 || currentRevision > revision || target.GetProperty("revision").GetUInt64() != revision ||
            currentHash.Length != 64 || targetHash.Length != 64 ||
            !currentHash.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f') ||
            !targetHash.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f')) throw new InvalidDataException("invalid checkpoint");
        var history = ReadUniqueJson(historyBytes);
        var prefix = new List<JsonElement>();
        foreach (var entry in history.EnumerateArray())
        {
            prefix.Add(entry.Clone());
            var statement = ReadUniqueJson(JsonOctets(entry.GetProperty("document"), 8 * 1024 * 1024));
            if (statement.GetProperty("revision").GetUInt64() == currentRevision) break;
        }
        if (prefix.Count == 0) throw new InvalidDataException("checkpoint absent from history");
        string temporary = Path.Combine(scratchDirectory, "verify-prefix-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            using (var f = new FileInfo(temporary).Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity()))
            { byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(prefix); f.Write(bytes); f.Flush(true); }
            StorageSecurity.Verify(temporary, false);
            var last = ReadUniqueJson(JsonOctets(prefix[^1].GetProperty("document"), 8 * 1024 * 1024));
            bool expired = last.GetProperty("expires_at").GetUInt64() <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var files = new { history = temporary, trust_anchor = anchorPath, trust_anchor_sha256 = anchorSha256, checkpoint = checkpointPath, profile_sha256 = profileSha256 };
            var verified = ReadUniqueJson(await runner(JsonSerializer.SerializeToUtf8Bytes(new { action = expired ? "verify_expired_publication" : "verify_publication", files }, CliJson), stop));
            if (!verified.GetProperty("verified").GetBoolean() || verified.GetProperty("revision").GetUInt64() != currentRevision ||
                verified.GetProperty("organizationId").GetString() != organization || verified.GetProperty("authorityId").GetString() != authority ||
                !CryptographicOperations.FixedTimeEquals(checkpointBytes, PublicFile(checkpointPath, 65536)))
                throw new InvalidDataException("current checkpoint changed or is not an ancestor");
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
        return new IndexedPublication(historyBytes, revision, targetHash, plan.PolicySha256);
    }
    static string PlacementDigest(PlaceTrustRequest request,PlacementPlan plan)=>Hash(JsonSerializer.SerializeToUtf8Bytes(new{request,plan.HistoryPath,plan.TrustReviewPath,plan.CheckpointReviewPath,plan.TrustPath,plan.CheckpointPath,plan.TrustSha256,plan.CheckpointSha256,plan.ProfileSha256,plan.PolicySha256},CliJson));
    static void ImmutablePublicFile(string path,byte[] data)
    {
        if(!OperatingSystem.IsWindows())throw new InvalidDataException("Windows required");
        if(File.Exists(path)){if(!CryptographicOperations.FixedTimeEquals(PublicFile(path,65536),data))throw new InvalidDataException("existing public output differs");return;}
        using(var f=new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity())){f.Write(data);f.Flush(true);}
        StorageSecurity.Verify(path,false);
    }
    private static async Task RegisterLocalTrust(string root, TrustSelection selection, PlacementPlan plan, string actor,
        Func<byte[], CancellationToken, Task<byte[]>> runner, CancellationToken stop)
    {
        foreach (string file in new[] { plan.TrustPath, plan.CheckpointPath })
        {
            string parent = Path.GetDirectoryName(file)!;
            StorageSecurity.EnsurePrivateDirectory(Path.GetDirectoryName(parent)!, machineOwned: true);
            StorageSecurity.EnsurePrivateDirectory(parent, machineOwned: true);
        }
        // A retry accepts only identical bytes if writing the files was interrupted.
        ImmutablePublicFile(plan.TrustPath, plan.TrustBytes);
        ImmutablePublicFile(plan.CheckpointPath, plan.CheckpointBytes);
        _ = CheckTrust(root, selection);
        await VerifyIndependent(root, selection, runner, stop);
        string directory = AuthorityDirectory(root, selection.AuthorityId);
        string name = "trust-registration-" + DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmssfffffff",
            System.Globalization.CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N") + ".json";
        var record = new TrustRegistration("kermaria-independent-trust-registration-v1", selection, actor, DateTimeOffset.UtcNow);
        ImmutablePublicFile(Path.Combine(directory, name), JsonSerializer.SerializeToUtf8Bytes(record, InputJson));
    }

    internal static async Task RegisterConfirmedLocalRights(string root, string organization, string authority, ulong revision,
        string policySha256, string trustPath, string trustSha256, string profileSha256, string checkpointPath,
        byte[] startingCheckpoint, string scratch, string actor, Func<byte[], CancellationToken, Task<byte[]>> runner,
        CancellationToken stop, AutomaticRenewalTarget? renewal = null, bool allowExpiredRecovery = false)
    {
        // Verify the exact predecessor against the signed prefix before moving the
        // registration. The installed engine keeps its old checkpoint until cutover.
        var verified = await ResolveIndexedPublication(root, organization, authority, revision, policySha256, trustPath,
            trustSha256, profileSha256, checkpointPath, startingCheckpoint, scratch, runner, stop);
        if (renewal is not null) EngineProvisionApi.RequireTimeOnlyRenewal(verified.History, renewal, allowExpiredRecovery);
        var request = new PlaceTrustRequest(organization, authority, revision, true, policySha256, trustSha256);
        var plan = await PlanPlacement(root, request, runner, stop);
        var selectedHead = ReadUniqueJson(plan.CheckpointBytes).Deserialize<Checkpoint>(CliJson);
        if (selectedHead?.PublicationSha256 != verified.PublicationSha256 ||
            !CryptographicOperations.FixedTimeEquals(verified.History, PublicFile(plan.HistoryPath, 16 * 1024 * 1024)) ||
            !CryptographicOperations.FixedTimeEquals(startingCheckpoint, PublicFile(checkpointPath, 65536)) ||
            !string.Equals(trustPath, plan.TrustPath, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Confirmed local policy or predecessor changed");
        string directory = AuthorityDirectory(root, authority);
        var prior = new TrustSelection(organization, authority, trustPath, trustSha256, checkpointPath, Hash(startingCheckpoint), true);
        var next = new TrustSelection(organization, authority, plan.TrustPath, plan.TrustSha256, plan.CheckpointPath, plan.CheckpointSha256, true);
        var current = LatestRegistration(directory);
        static bool Matches(TrustSelection actual, TrustSelection expected) =>
            string.Equals(actual.TrustPath, expected.TrustPath, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(actual.CheckpointPath, expected.CheckpointPath, StringComparison.OrdinalIgnoreCase) &&
            actual with { TrustPath = expected.TrustPath, CheckpointPath = expected.CheckpointPath } == expected;
        if (current is null || current.Version != "kermaria-independent-trust-registration-v1")
            throw new InvalidDataException("Confirmed local trust registration changed");
        if (Matches(current.Selection, next)) return;
        if (!Matches(current.Selection, prior)) throw new InvalidDataException("Confirmed local trust registration changed");
        await RegisterLocalTrust(root, next, plan, actor, runner, stop);
    }

    static async Task<AuthorityState> InspectAuthority(string root,string authorityId,Func<byte[],CancellationToken,Task<byte[]>> runner,CancellationToken stop)
    {
        var catalog=Catalog(root,authorityId);string dir=AuthorityDirectory(root,authorityId),keyPath=Path.Combine(dir,"issuer.pub");
        string publicationLock=Path.Combine(PublicationDirectory(dir),"issuer.lock");StorageSecurity.Verify(publicationLock,false);
        using var heldLock=new FileStream(publicationLock,FileMode.Open,FileAccess.Read,FileShare.None);
        string? keyHash=null;if(File.Exists(keyPath)){byte[] key=PublicFile(keyPath,32);if(key.Length!=32)throw new InvalidDataException("invalid issuer public key");keyHash=Hash(key);}
        object? latest=LatestPublication(dir,catalog.OrganizationId,authorityId);object? trust=null;string status="not_registered";bool enginePreparationReady=false;
        try{
            string engineRoot=Path.GetDirectoryName(root)??throw new InvalidDataException("Authority root unavailable");
            if(EngineProvisionApi.ReadInstalledIndexedAuthority(engineRoot,catalog.OrganizationId,authorityId) is { } indexed)
            {
                (trust,enginePreparationReady)=await InspectIndexedCurrentTrust(indexed,catalog.OrganizationId,authorityId,keyHash,latest,runner,stop);
                status="registered";
                return new(authorityId,catalog.OrganizationId,AuthorityIssuerPath(dir),keyPath,keyHash,latest,trust,status,enginePreparationReady);
            }
            var record=LatestRegistration(dir);
            if(record is not null){
            if(record.Version!="kermaria-independent-trust-registration-v1"||record.Selection.AuthorityId!=authorityId||record.Selection.OrganizationId!=catalog.OrganizationId)throw new InvalidDataException();
            var (floor,publicSha)=CheckTrust(root,record.Selection);
            bool expired=await VerifyIndependent(root,record.Selection,runner,stop);
            byte[] anchorBytes=PublicFile(record.Selection.TrustPath,65536);if(Hash(anchorBytes)!=record.Selection.TrustSha256)throw new InvalidDataException("trust changed");
            var anchor=ReadUniqueJson(anchorBytes);
            bool matchesLatest=latest is not null&&JsonSerializer.SerializeToElement(latest).GetProperty("revision").GetUInt64()==floor.GetProperty("revision").GetUInt64();
            enginePreparationReady=matchesLatest&&!expired;
            trust=new{trustPath=record.Selection.TrustPath,trustSha256=record.Selection.TrustSha256,checkpointPath=record.Selection.CheckpointPath,
                checkpointSha256=record.Selection.CheckpointSha256,checkpoint=new{revision=floor.GetProperty("revision").GetUInt64(),publicationSha256=floor.GetProperty("publication_sha256").GetString()},
                excludedAuthoritySha256=DigestList(anchor.GetProperty("excluded_authority_sha256")),requiredRevokedSubjects=DigestList(anchor.GetProperty("required_revoked_subjects")),
                publicKeySha256=publicSha,registeredBy=record.Actor,record.RegisteredAt,pinsVerified=true,chainVerified=true,expired,matchesLatestPublication=matchesLatest,independentCustodyVerified=false};status="registered";
            }
        }catch(Exception e)when(e is IOException or InvalidDataException or JsonException or ArgumentException or UnauthorizedAccessException or KeyNotFoundException or FormatException or InvalidOperationException or OverflowException){status="unavailable_or_changed";}
        return new(authorityId,catalog.OrganizationId,AuthorityIssuerPath(dir),keyPath,keyHash,latest,trust,status,enginePreparationReady);
    }

    static async Task<(object Trust, bool Ready)> InspectIndexedCurrentTrust(EngineProvisionApi.InstalledIndexedAuthority indexed,
        string organization, string authority, string? publicKeySha256, object? latest,
        Func<byte[],CancellationToken,Task<byte[]>> runner, CancellationToken stop)
    {
        byte[] anchorBytes = PublicFile(indexed.TrustAnchor, 65536);
        byte[] checkpointBytes = PublicFile(indexed.Checkpoint, 65536);
        if (Hash(anchorBytes) != indexed.TrustAnchorSha256) throw new InvalidDataException("Indexed trust anchor changed");
        var anchor = ReadUniqueJson(anchorBytes);
        if (Hash(JsonOctets(anchor.GetProperty("issuer_public_key"), 32)) != publicKeySha256)
            throw new InvalidDataException("Indexed authority issuer mismatch");
        var checkpoint = JsonSerializer.Deserialize<IndexedCheckpoint>(checkpointBytes, CommercialCheckpointClient.Json)
            ?? throw new InvalidDataException("Indexed checkpoint unavailable");
        if (!checkpoint.Valid) throw new InvalidDataException("Invalid indexed checkpoint");
        var files = new
        {
            history = indexed.History, publication_directory = indexed.Directory, trust_anchor = indexed.TrustAnchor,
            trust_anchor_sha256 = indexed.TrustAnchorSha256, checkpoint = indexed.Checkpoint, profile_sha256 = indexed.ProfileSha256
        };
        JsonElement verified;
        bool expired = false;
        try { verified = ReadUniqueJson(await runner(JsonSerializer.SerializeToUtf8Bytes(new { action = "verify_publication", files }, CliJson), stop)); }
        catch (InvalidDataException)
        {
            verified = ReadUniqueJson(await runner(JsonSerializer.SerializeToUtf8Bytes(new { action = "verify_expired_publication", files }, CliJson), stop));
            expired = true;
        }
        if (!verified.GetProperty("verified").GetBoolean() || verified.GetProperty("organizationId").GetString() != organization ||
            verified.GetProperty("authorityId").GetString() != authority || verified.GetProperty("revision").GetUInt64() != checkpoint.Revision ||
            !CryptographicOperations.FixedTimeEquals(checkpointBytes, PublicFile(indexed.Checkpoint, 65536)))
            throw new InvalidDataException("Indexed checkpoint changed or failed verification");

        bool matches = false;
        if (latest is not null)
        {
            var head = JsonSerializer.SerializeToElement(latest);
            if (head.GetProperty("revision").GetUInt64() == checkpoint.Revision &&
                head.GetProperty("policySha256").GetString() == verified.GetProperty("policySha256").GetString())
            {
                string review = head.GetProperty("checkpointReviewPath").GetString() ?? throw new InvalidDataException("Publication checkpoint unavailable");
                var candidate = JsonSerializer.Deserialize<IndexedCheckpoint>(PublicFile(review, 65536), CommercialCheckpointClient.Json);
                matches = candidate == checkpoint;
            }
        }
        return (new
        {
            trustPath = indexed.TrustAnchor, trustSha256 = indexed.TrustAnchorSha256,
            checkpointPath = indexed.Checkpoint, checkpointSha256 = Hash(checkpointBytes),
            checkpoint = new { revision = checkpoint.Revision, publicationSha256 = checkpoint.PublicationSha256 },
            excludedAuthoritySha256 = DigestList(anchor.GetProperty("excluded_authority_sha256")),
            requiredRevokedSubjects = DigestList(anchor.GetProperty("required_revoked_subjects")),
            publicKeySha256, indexed = true, pinsVerified = true, chainVerified = true, expired,
            matchesLatestPublication = matches, independentCustodyVerified = false
        }, matches && !expired);
    }
    static TrustRegistration? LatestRegistration(string dir)
    {
        var paths=Directory.EnumerateFiles(dir,"trust-registration-*.json").Take(257).OrderByDescending(x=>x,StringComparer.Ordinal).ToArray();
        if(paths.Length>256)throw new InvalidDataException("trust catalog too large");
        return paths.Length==0?null:ReadUniqueJson(PublicFile(paths[0],65536)).Deserialize<TrustRegistration>(InputJson)??throw new InvalidDataException();
    }
    /// Resolve the normal engine-wizard selection from a fresh, locked public
    /// authority snapshot. The host must authenticate and authorize this call.
    /// It does not establish independent external custody or activate a service.
    public static async Task<Dictionary<string,string>> ResolveEnginePolicy(
        string authorityRoot,string organizationId,string authorityId,
        Func<byte[],CancellationToken,Task<byte[]>> runAuthority,CancellationToken cancellationToken, bool allowExpired = false)
    {
        if(!Path.IsPathFullyQualified(authorityRoot)||authorityRoot.StartsWith(@"\\")||!Id(organizationId)||!Id(authorityId))throw new InvalidDataException("explicit authority selection required");
        cancellationToken.ThrowIfCancellationRequested();
        var state=await InspectAuthority(authorityRoot,authorityId,runAuthority,cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        return ResolveEnginePolicySnapshot(state,organizationId,authorityId,allowExpired);
    }
    internal static async Task<bool> AuthorizesLocalIpsec(string root,string organizationId,string authorityId,
        string tunnelId,string configurationSha256,Func<byte[],CancellationToken,Task<byte[]>> runner,CancellationToken stop)
    {
        var state=await InspectAuthority(root,authorityId,runner,stop);
        RequireLocalIpsecAuthority(state, organizationId, authorityId);
        var publication=JsonSerializer.SerializeToElement(state.LatestPublication);
        if(!publication.GetProperty("policyAvailable").GetBoolean())return false;
        var policy=publication.GetProperty("policy").Deserialize<Policy>()??throw new InvalidDataException("Signed policy is unavailable");
        if(policy.IpsecTunnels?.Any(grant=>grant.TunnelId==tunnelId&&grant.ConfigurationSha256==configurationSha256)!=true)return false;
        string authorityRoot=Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar);
        if(!string.Equals(Path.GetFileName(authorityRoot),"policy-authority",StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Unexpected authority root");
        string managementRoot=Directory.GetParent(authorityRoot)?.FullName??throw new InvalidDataException("Missing management root");
        var observed=await CommercialSessionsApi.ReadLocalPolicy(managementRoot,organizationId,null,stop);
        if(!MatchesObservedIpsecPolicy(organizationId,publication.GetProperty("revision").GetUInt64(),
            publication.GetProperty("policySha256").GetString(),observed))
            throw new LocalIpsecPolicyUnconfirmedException();
        return true;
    }

    internal sealed class LocalIpsecPolicyExpiredException() : IOException("site_ipsec_policy_expired");
    internal sealed class LocalIpsecPolicyUnconfirmedException() : IOException("site_ipsec_policy_not_applied");

    internal static bool MatchesObservedIpsecPolicy(string organizationId,ulong revision,string? sha256,
        CommercialSessionsApi.EngineLocalPolicy? observed) =>
        revision>0 && sha256 is { Length:64 } && observed is { Version:1, Mode:"COMMERCIAL", Source:"engine", Hub:null, Grants:{ Length:0 } } &&
        observed.Organization==organizationId && observed.PolicyRevision==revision.ToString(System.Globalization.CultureInfo.InvariantCulture) &&
        observed.PolicySha256==sha256;

    private static void RequireLocalIpsecAuthority(AuthorityState state, string organizationId, string authorityId)
    {
        if (state.IndependentTrust is not null)
        {
            var trust = JsonSerializer.SerializeToElement(state.IndependentTrust);
            if (trust.ValueKind == JsonValueKind.Object && trust.TryGetProperty("expired", out var expired) && expired.ValueKind == JsonValueKind.True)
            {
                // This only identifies a verified expired state for refusal.
                // The returned material is never used to authorize the tunnel.
                _ = ResolveEnginePolicySnapshot(state, organizationId, authorityId, allowExpired: true);
                throw new LocalIpsecPolicyExpiredException();
            }
        }
        _ = ResolveEnginePolicySnapshot(state, organizationId, authorityId);
    }
    static Dictionary<string,string> ResolveEnginePolicySnapshot(AuthorityState state,string organizationId,string authorityId,
        bool allowExpired = false)
    {
        if(state.OrganizationId!=organizationId||state.AuthorityId!=authorityId||(!state.EnginePreparationReady&&!allowExpired)||state.TrustState!="registered"||state.LatestPublication is null||state.IndependentTrust is null||state.PublicKeySha256 is null)throw new InvalidDataException("selected authority is not ready for engine preparation");
        var latest=JsonSerializer.SerializeToElement(state.LatestPublication);var trust=JsonSerializer.SerializeToElement(state.IndependentTrust);
        if(!state.EnginePreparationReady&&(!trust.TryGetProperty("expired",out var expired)||expired.ValueKind!=JsonValueKind.True))
            throw new InvalidDataException("selected authority has no verified expired predecessor");
        if(!latest.GetProperty("artifactIntegrityVerified").GetBoolean()||!trust.GetProperty("pinsVerified").GetBoolean()||!trust.GetProperty("chainVerified").GetBoolean()||!trust.GetProperty("matchesLatestPublication").GetBoolean()||
            latest.GetProperty("revision").GetUInt64()!=trust.GetProperty("checkpoint").GetProperty("revision").GetUInt64()||trust.GetProperty("publicKeySha256").GetString()!=state.PublicKeySha256)throw new InvalidDataException("authority verification changed");
        string Field(JsonElement value,string name)=>value.GetProperty(name).GetString() is {Length:>0} s?s:throw new InvalidDataException("verified public field missing");
        string trustHash=Field(trust,"trustSha256"),profileHash=Field(latest,"profileSha256");
        static bool Digest(string s)=>s.Length==64&&s.All(ch=>char.IsAsciiDigit(ch)||ch is >= 'a' and <= 'f');
        if(!Digest(trustHash)||!Digest(profileHash))throw new InvalidDataException("verified digest invalid");
        return new Dictionary<string,string>(StringComparer.Ordinal){
            ["document"]=Field(latest,"documentPath"),["signature"]=Field(latest,"signaturePath"),["publicKey"]=state.PublicKeyPath,
            ["history"]=Field(latest,"historyPath"),["trustAnchor"]=Field(trust,"trustPath"),["checkpoint"]=Field(trust,"checkpointPath"),
            ["trustAnchorSha256"]=trustHash,["profileSha256"]=profileHash};
    }
    /// Pure transition candidate builder. The caller MUST obtain policy from a
    /// fresh ResolveEnginePolicy result and perform the host's authorization,
    /// configuration pinning, service and replay-state protocol separately.
    /// No runtime state or file is changed here.
    public static byte[] BuildPolicyTransitionCandidate(byte[] currentEngineConfig,string organizationId,IReadOnlyDictionary<string,string> policy)
        => BuildPolicyTransitionCandidateCore(currentEngineConfig, organizationId, policy, changeAuthority: false);

    private static byte[] BuildPolicyTransitionCandidateCore(byte[] currentEngineConfig,string organizationId,
        IReadOnlyDictionary<string,string> policy, bool changeAuthority)
    {
        if(currentEngineConfig is null||currentEngineConfig.Length is <1 or >65536||!Id(organizationId)||policy is null)throw new InvalidDataException("invalid transition input");
        string[] keys=["document","signature","publicKey","history","trustAnchor","checkpoint","trustAnchorSha256","profileSha256"];
        if(policy.Count!=keys.Length||keys.Any(k=>!policy.TryGetValue(k,out string? v)||string.IsNullOrWhiteSpace(v)))throw new InvalidDataException("verified policy selection required");
        foreach(string k in keys.Take(6))if(!Path.IsPathFullyQualified(policy[k])||policy[k].StartsWith(@"\\"))throw new InvalidDataException("local policy paths required");
        static bool Digest(string s)=>s.Length==64&&s.All(ch=>char.IsAsciiDigit(ch)||ch is >= 'a' and <= 'f');
        if(!Digest(policy["trustAnchorSha256"])||!Digest(policy["profileSha256"]))throw new InvalidDataException("invalid policy digest");
        using(var parsed=JsonDocument.Parse(currentEngineConfig))ConfigurationStore.Unique(parsed.RootElement);
        var node=System.Text.Json.Nodes.JsonNode.Parse(currentEngineConfig)?.AsObject()??throw new InvalidDataException("engine configuration required");
        if(node["mode"]?.GetValue<string>()!="COMMERCIAL"||node["policy_organization"]?.GetValue<string>()!=organizationId)throw new InvalidDataException("engine scope mismatch");
        var authority=node["production_authority"]?.AsObject()??throw new InvalidDataException("engine authority missing");
        if(authority.ContainsKey("publication_directory"))throw new InvalidDataException("indexed publication uses the configured checkpoint");
        if (!changeAuthority)
        {
            if(!string.Equals(authority["trust_anchor_sha256"]?.GetValue<string>(),policy["trustAnchorSha256"],StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("trust rotation requires explicit reconfiguration");
            if(!string.Equals(authority["profile_sha256"]?.GetValue<string>(),policy["profileSha256"],StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("deployment profile rebind requires explicit reconfiguration");
        }
        else
        {
            authority["trust_anchor_sha256"] = policy["trustAnchorSha256"];
            authority["profile_sha256"] = policy["profileSha256"];
        }
        node["policy_document"]=policy["document"];node["policy_signature"]=policy["signature"];node["policy_public_key"]=policy["publicKey"];
        authority["history"]=policy["history"];authority["trust_anchor"]=policy["trustAnchor"];authority["checkpoint"]=policy["checkpoint"];
        byte[] result=JsonSerializer.SerializeToUtf8Bytes(node);if(result.Length>65536)throw new InvalidDataException("engine configuration too large");return result;
    }

    public static void ValidatePreparedDirectoryRebind(byte[] current,byte[] prepared,string organization,string preparedDirectory,
        IReadOnlyDictionary<string,string> verifiedPolicy)
    {
        using var oldDocument=JsonDocument.Parse(current);
        using var newDocument=JsonDocument.Parse(prepared);
        var old=oldDocument.RootElement;
        var next=newDocument.RootElement;
        ConfigurationStore.Unique(old);
        ConfigurationStore.Unique(next);
        if(!Id(organization)||old.GetProperty("mode").GetString()!="COMMERCIAL"||next.GetProperty("mode").GetString()!="COMMERCIAL"||
           string.Equals(old.GetProperty("policy_organization").GetString(),organization,StringComparison.OrdinalIgnoreCase)||
           next.GetProperty("policy_organization").GetString()!=organization||
           old.GetProperty("authentication").GetProperty("type").GetString()!="certificate"||
           next.GetProperty("authentication").GetProperty("type").GetString()!="directory_broker"||next.TryGetProperty("client_pki",out _)||
           next.GetProperty("identity_directory").ValueKind!=JsonValueKind.Null)
            throw new InvalidDataException("explicit certificate-to-AD organization rebind required");
        var oldAdmin=old.GetProperty("administration");
        var nextAdmin=next.GetProperty("administration");
        static string? TextField(JsonElement item,string field)=>item.GetProperty(field).GetString();
        if(!IPAddress.Parse(TextField(old,"bind_ip")!).Equals(IPAddress.Parse(TextField(next,"bind_ip")!))||
           old.GetProperty("port").GetInt32()!=next.GetProperty("port").GetInt32()||
           oldAdmin.GetProperty("port").GetInt32()!=nextAdmin.GetProperty("port").GetInt32())
            throw new InvalidDataException("rebind must preserve the existing listening endpoints");
        var peers=next.GetProperty("allowed_peers").EnumerateArray().Select(x=>IPAddress.Parse(x.GetString()!)).ToArray();
        if(peers.Length is <1 or >32||peers.Distinct().Count()!=peers.Length||
           peers.Any(address=>address.Equals(IPAddress.Any)||address.Equals(IPAddress.IPv6Any)))
            throw new InvalidDataException("rebind requires an explicit list of peer addresses");
        (JsonElement Old,JsonElement Next,string Field,string Name)[] runtimeFiles=[(old,next,"policy_state","policy.state"),
            (old,next,"policy_journal_key","policy-journal.key"),(old,next,"listeners_file","listeners.json"),
            (oldAdmin,nextAdmin,"read_token_file","read.token"),(oldAdmin,nextAdmin,"control_token_file","control.token"),
            (oldAdmin,nextAdmin,"journal_file","administration.journal")];
        var oldPaths=runtimeFiles.Select(file=>Path.GetFullPath(TextField(file.Old,file.Field)!)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach(var file in runtimeFiles)
        {
            string expectedPath=Path.Combine(preparedDirectory,file.Name);
            if(!string.Equals(TextField(file.Next,file.Field),expectedPath,StringComparison.OrdinalIgnoreCase)||oldPaths.Contains(expectedPath))
                throw new InvalidDataException("prepared rebind requires independent state and runtime files");
        }
        var oldAuthority=old.GetProperty("production_authority");
        var authority=next.GetProperty("production_authority");
        if(oldAuthority.TryGetProperty("publication_directory",out _)||authority.TryGetProperty("publication_directory",out _))
            throw new InvalidDataException("indexed publication requires an explicit authority migration");
        foreach(var field in new[]{(next,"policy_document","document"),(next,"policy_signature","signature"),(next,"policy_public_key","publicKey"),
            (authority,"history","history"),(authority,"trust_anchor","trustAnchor"),(authority,"checkpoint","checkpoint"),
            (authority,"trust_anchor_sha256","trustAnchorSha256"),(authority,"profile_sha256","profileSha256")})
            if(!verifiedPolicy.TryGetValue(field.Item3,out var value)||TextField(field.Item1,field.Item2)!=value)
                throw new InvalidDataException("prepared rebind policy differs from verified publication");
        if(string.Equals(TextField(oldAuthority,"trust_anchor_sha256"),TextField(authority,"trust_anchor_sha256"),StringComparison.OrdinalIgnoreCase)||
           string.Equals(TextField(oldAuthority,"profile_sha256"),TextField(authority,"profile_sha256"),StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("prepared rebind requires independently pinned organization trust and profile");
    }

    public static byte[] BuildDirectoryAuthenticationCandidate(byte[] candidate,string pipeName,string tokenPath,
        string brokerExecutable,string brokerSha256)
    {
        using(var parsed=JsonDocument.Parse(candidate))ConfigurationStore.Unique(parsed.RootElement);
        var node=JsonNode.Parse(candidate)?.AsObject()??throw new InvalidDataException("engine configuration required");
        if(node["mode"]?.GetValue<string>()!="COMMERCIAL"||
           node["authentication"] is not JsonObject authentication||authentication.Count!=1||
           authentication["type"]?.GetValue<string>()!="certificate"||node["client_pki"] is not JsonObject)
            throw new InvalidDataException("migration requires a certificate-only commercial engine");
        node["authentication"]=JsonSerializer.SerializeToNode(new{
            type="directory_broker",pipe_name=pipeName,token_file=tokenPath,
            broker_executable=brokerExecutable,broker_executable_sha256=brokerSha256
        });
        // In directory mode client_pki makes the TLS endpoint require mTLS.
        node.Remove("client_pki");
        node.Remove("optional_directory_client_certificate");
        return JsonSerializer.SerializeToUtf8Bytes(node);
    }
    // Recovery may only move the validity window and revision of the exact policy.
    public static void ValidateExpiredRecoveryPolicy(Policy previous,Policy candidate)
    {
        if(previous.Revision==ulong.MaxValue||candidate.Revision!=previous.Revision+1||candidate.IssuedAt<previous.ExpiresAt||candidate.ExpiresAt<=candidate.IssuedAt)
            throw new InvalidDataException("invalid recovery revision or validity");
        var retained=JsonSerializer.SerializeToNode(previous,PolicyJson)!.AsObject();
        var proposed=JsonSerializer.SerializeToNode(candidate,PolicyJson)!.AsObject();
        retained["revision"]=candidate.Revision;
        retained["issued_at"]=candidate.IssuedAt;
        retained["expires_at"]=candidate.ExpiresAt;
        if(!JsonNode.DeepEquals(retained,proposed))throw new InvalidDataException("recovery cannot change policy rights");
    }
    static object Payload(AuthoringRequest r,string root,string actor,bool confirm,string? hash)
    {
        if(r.Operation=="create_issuer"&&r.Issuer is not null&&r.Publication is null)
        {
            var q=r.Issuer;Within(root,q.IssuerPath);Within(root,q.PublicKeyPath);
            _=EnsureAuthorityBinding(root,q.Approval,q.IssuerPath,q.PublicKeyPath,false);
            if(q.Approval.Owner!=actor||q.Approval.Operation!="CREATE_ISSUER")throw new InvalidDataException("owner review mismatch");
            return confirm?new{action="create_issuer",request=q,confirmation_sha256=hash}:new{action="prepare_create_issuer",request=q};
        }
        if(r.Operation=="publish"&&r.Publication is not null&&r.Issuer is null)
        {
            var q=r.Publication;Within(root,q.IssuerPath);Within(root,q.PublicKeyPath);
            string dir=EnsureAuthorityBinding(root,q.Approval,q.IssuerPath,q.PublicKeyPath,true);
            if(q.PreviousHistory is not null)Within(root,q.PreviousHistory);
            if(q.TrustAnchor is not null)_=PublicFile(q.TrustAnchor,65536);
            if(q.Approval.Operation is "ADVANCE" or "RECOVER_EXPIRED"){
                if(q.PreviousHistory is null)throw new InvalidDataException("verified previous history required");
                var history=ReadUniqueJson(PublicFile(q.PreviousHistory,16*1024*1024));
                if(history.ValueKind!=JsonValueKind.Array||history.GetArrayLength() is <1 or >256)throw new InvalidDataException("invalid history");
                var previous=ReadUniqueJson(JsonOctets(history[history.GetArrayLength()-1].GetProperty("document"),8*1024*1024));
                if(previous.GetProperty("profile_sha256").GetString()!=q.Approval.ProfileSha256)throw new InvalidDataException("deployment profile rebind requires explicit engine reconfiguration");
            }
            if(q.Approval.Operation is "ADVANCE" or "RECOVER_EXPIRED" && !string.Equals(dir,Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar),StringComparison.OrdinalIgnoreCase)){
                var registration=LatestRegistration(dir)??throw new InvalidDataException("independent trust registration required");
                if(registration.Version!="kermaria-independent-trust-registration-v1"||registration.Selection.AuthorityId!=q.Approval.AuthorityId||registration.Selection.OrganizationId!=q.Approval.OrganizationId)throw new InvalidDataException("trust registration mismatch");
                var (floor,_)=CheckTrust(root,registration.Selection);
                if(q.TrustAnchor!=registration.Selection.TrustPath||q.TrustAnchorSha256!=registration.Selection.TrustSha256||q.Approval.BaseCheckpoint is null||
                    q.Approval.BaseCheckpoint.Revision!=floor.GetProperty("revision").GetUInt64()||q.Approval.BaseCheckpoint.PublicationSha256!=floor.GetProperty("publication_sha256").GetString())throw new InvalidDataException("independent checkpoint mismatch");
            }
            if(q.Approval.Operation is "ADVANCE" or "RECOVER_EXPIRED" && string.Equals(dir,Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar),StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("advance requires a cataloged authority and independent trust");
            if(q.Approval.Operation=="RECOVER_EXPIRED") {
                if(q.Approval.Version!=3)throw new InvalidDataException("recovery requires approval version 3");
                var latest=JsonSerializer.SerializeToElement(LatestPublication(dir,q.Approval.OrganizationId,q.Approval.AuthorityId)??throw new InvalidDataException("latest publication required"));
                if(latest.GetProperty("historyPath").GetString()!=q.PreviousHistory||latest.GetProperty("revision").GetUInt64()!=q.Approval.BaseCheckpoint?.Revision||
                    latest.GetProperty("expiresAt").GetUInt64()>(ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()||!latest.GetProperty("policyAvailable").GetBoolean())throw new InvalidDataException("expired latest checkpoint required");
                var previousPolicy=latest.GetProperty("policy").Deserialize<Policy>(InputJson)??throw new InvalidDataException("previous policy unavailable");
                ValidateExpiredRecoveryPolicy(previousPolicy,q.Policy);
            }
            if(q.Approval.Owner!=actor||q.Approval.Operation is not("GENESIS" or "ADVANCE" or "RECOVER_EXPIRED"))throw new InvalidDataException("owner review mismatch");
            return confirm?new{action="publish",request=q,confirmation_sha256=hash}:new{action="prepare_publication",request=q};
        }
        throw new InvalidDataException("explicit authoring operation required");
    }
    static async Task<byte[]> ReadBoundedStdout(Stream stream,CancellationToken stop)
    {
        const int maximum=32768;
        using var output=new MemoryStream(maximum);byte[] buffer=new byte[8192];
        while(true){
            int allowed=Math.Min(buffer.Length,maximum+1-(int)output.Length);
            int n=await stream.ReadAsync(buffer.AsMemory(0,allowed),stop);
            if(n==0)return output.ToArray();
            if(output.Length+n>maximum)throw new InvalidDataException("authority output too large");
            output.Write(buffer,0,n);
        }
    }
    static async Task DrainStderr(Stream stream,CancellationToken stop)
    {
        byte[] buffer=new byte[4096];
        while(await stream.ReadAsync(buffer.AsMemory(),stop)!=0){}
    }
    static void StopHelper(Process process){try{if(!process.HasExited)process.Kill(true);}catch{}}
    static async Task<byte[]> CaptureHelper(Process process,CancellationToken stop)
    {
        var stdout=ReadBoundedStdout(process.StandardOutput.BaseStream,stop);
        var stderr=DrainStderr(process.StandardError.BaseStream,stop);
        var exited=process.WaitForExitAsync(stop);
        var pending=new List<Task>{stdout,stderr,exited};
        try{
            // Observe stream faults immediately, even when the child remains alive.
            while(pending.Count>0){var completed=await Task.WhenAny(pending);await completed;pending.Remove(completed);}
            if(process.ExitCode!=0)throw new InvalidDataException("authority refused");
            return await stdout;
        }catch{StopHelper(process);throw;}
    }
    // pin values are supplied by the host from independently verified release
    // metadata, not by the HTTP request. The held handle prevents replacement.
    public static async Task<byte[]> RunVerified(string executable,string executableSha256,string signerSha256,byte[] input,CancellationToken stop)
    {
        if(!OperatingSystem.IsWindows()||!Path.IsPathFullyQualified(executable)||input.Length>1048576)throw new InvalidDataException();
        StorageSecurity.Verify(executable,false);
        using var file=new FileStream(executable,FileMode.Open,FileAccess.Read,FileShare.Read);
        UpdatePackageAuthenticode.Verify(executable,file,signerSha256);file.Position=0;
        if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(file),Convert.FromHexString(executableSha256)))throw new InvalidDataException("authority executable mismatch");
        using var process=new Process{StartInfo=new ProcessStartInfo(executable){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true}};
        if(!process.Start())throw new InvalidDataException("authority unavailable");
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(stop);timeout.CancelAfter(TimeSpan.FromSeconds(30));
        var capture=CaptureHelper(process,timeout.Token);
        try{
            await process.StandardInput.BaseStream.WriteAsync(input,timeout.Token);process.StandardInput.Close();
            byte[] bytes=await capture;using var parsed=JsonDocument.Parse(bytes);ConfigurationStore.Unique(parsed.RootElement);return bytes;
        }catch{StopHelper(process);try{await capture;}catch{}throw;}
    }
    public static void Map(WebApplication app,ConfigurationStore store,string authorityRoot,Func<string> actor,Func<byte[],CancellationToken,Task<byte[]>> runAuthority)
    {
        async Task<IResult> Run(object payload,HttpContext context)=>Results.Bytes(await runAuthority(JsonSerializer.SerializeToUtf8Bytes(payload,CliJson),context.RequestAborted),"application/json");
        MapInitialProtection(app,store,authorityRoot,actor,runAuthority);
        app.MapPost("/api/v1/policy-authoring/authorities/prepare",async(HttpContext c)=>{
            string who=actor();_=Session(c,who);var input=await Read<AuthoritySelection>(c);
            return await EngineProvisionApi.WithEnginePolicyGate(()=>{
                try{
                    var (issuerPath, publicKeyPath, publications) = PrepareAuthorityStorage(authorityRoot,input,who);
                    return Task.FromResult(Results.Ok(new{input.OrganizationId,input.AuthorityId,issuerPath,publicKeyPath,publications,issuerCreated=false,trustInstalled=false}));
                }catch(InvalidDataException e)when(e.Message.StartsWith("Unsafe custodian storage",StringComparison.Ordinal)||e.Message.StartsWith("Legacy publication storage",StringComparison.Ordinal)||e.Message.StartsWith("Ambiguous legacy",StringComparison.Ordinal)){
                    return Task.FromResult(Results.BadRequest(new{error="custodian_storage_requires_review",detail=e.Message}));
                }
            },c.RequestAborted);
        });
        app.MapGet("/api/v1/policy-authoring/state",async(HttpContext c)=>{
            _=Session(c,actor());string catalogDir=Path.Combine(authorityRoot,"authorities");
            if(!Directory.Exists(catalogDir))return Results.Ok(new{authorities=Array.Empty<AuthorityState>(),unavailable=Array.Empty<string>(),advanceAvailable=true,advanceReason=(string?)null,advanceAppliesEngine=false,engineTransitionRequiresReview=true,localRightsPublicationAvailable=true,localNewBindingsAvailable=true});
            StorageSecurity.Verify(catalogDir,false);var dirs=Directory.EnumerateDirectories(catalogDir).Take(257).ToArray();
            if(dirs.Length>256)throw new InvalidDataException("authority inventory too large");
            var states=new List<AuthorityState>();var unavailable=new List<string>();
            foreach(string dir in dirs.OrderBy(x=>x,StringComparer.Ordinal)){
                string id=Path.GetFileName(dir);try{states.Add(await InspectAuthority(authorityRoot,id,runAuthority,c.RequestAborted));}
                catch(Exception e)when(e is IOException or InvalidDataException or JsonException or ArgumentException or UnauthorizedAccessException or KeyNotFoundException or FormatException or InvalidOperationException or OverflowException){unavailable.Add(id);}
            }
            return Results.Ok(new{authorities=states,unavailable,advanceAvailable=true,advanceReason=(string?)null,advanceAppliesEngine=false,engineTransitionRequiresReview=true,localRightsPublicationAvailable=true,localNewBindingsAvailable=true});
        });
        app.MapGet("/api/v1/policy-authoring/authorities/{authorityId}/history", async (string authorityId, HttpContext context) =>
        {
            _ = Session(context, actor());
            try { return await ReadRegisteredPublicationAudit(authorityRoot, authorityId, runAuthority, context.RequestAborted); }
            catch (Exception error) when (error is IOException or InvalidDataException or JsonException or
                UnauthorizedAccessException or InvalidOperationException or ArgumentException or KeyNotFoundException)
            { return Results.Conflict(new { error = "policy_audit_unavailable" }); }
        });
        app.MapPost("/api/v1/policy-authoring/trust/place/prepare",async(HttpContext c)=>{
            string who=actor(),session=Session(c,who);var request=await Read<PlaceTrustRequest>(c);
            var plan=await PlanPlacement(authorityRoot,request,runAuthority,c.RequestAborted);string requestHash=PlacementDigest(request,plan);
            string digest=FreshReview("KERMARIA-TRUST-PLACEMENT-REVIEW-V1",Hash(Encoding.UTF8.GetBytes(who+"\0"+requestHash)));
            foreach(var pair in PlacementReviews)if(pair.Value.Expires<=DateTimeOffset.UtcNow)PlacementReviews.TryRemove(pair.Key,out _);
            if(PlacementReviews.Count>=128&&!PlacementReviews.ContainsKey(session))return Results.StatusCode(429);
            PlacementReviews[session]=new(who,requestHash,digest,DateTimeOffset.UtcNow.AddMinutes(2));
            return Results.Ok(new{request,confirmationSha256=digest,plan.HistoryPath,plan.TrustReviewPath,plan.CheckpointReviewPath,
                plan.TrustPath,plan.CheckpointPath,plan.TrustSha256,plan.CheckpointSha256,plan.ProfileSha256,plan.PolicySha256,
                signatureConsistent=true,trustInstalled=false,engineModified=false,independentCustodyVerified=false,externalCustodyVerified=false});
        });
        app.MapPost("/api/v1/policy-authoring/trust/place/confirm",async(HttpContext c)=>{
            string who=actor(),session=Session(c,who);var input=await Read<PlaceTrustConfirmation>(c);
            return await EngineProvisionApi.WithEnginePolicyGate(async ()=>{
            if(EngineProvisionApi.HasPendingIndexedPolicyChange(Path.GetDirectoryName(authorityRoot)!))
                return Results.Conflict(new{error="indexed_policy_change_pending"});
            if(!OperatingSystem.IsWindows())throw new InvalidDataException("Windows required");
            if(!PlacementReviews.TryRemove(session,out var pending)||pending.Actor!=who||pending.Expires<=DateTimeOffset.UtcNow||pending.ConfirmationSha256!=input.ConfirmationSha256)return Results.Conflict(new{error="review_expired_or_changed"});
            var plan=await PlanPlacement(authorityRoot,input.Request,runAuthority,c.RequestAborted);
            if(pending.RequestSha256!=PlacementDigest(input.Request,plan))return Results.Conflict(new{error="review_expired_or_changed"});
            var selection=new TrustSelection(input.Request.OrganizationId,input.Request.AuthorityId,plan.TrustPath,plan.TrustSha256,plan.CheckpointPath,plan.CheckpointSha256,true);
            await RegisterLocalTrust(authorityRoot,selection,plan,who,runAuthority,c.RequestAborted);
            return Results.Ok(new{registered=true,selection,plan.ProfileSha256,plan.PolicySha256,engineModified=false,pinsVerified=true,chainVerified=true,
                independentCustodyVerified=false,externalCustodyVerified=false});
            },c.RequestAborted);
        });
        app.MapPost("/api/v1/policy-authoring/trust/inspect",async(HttpContext c)=>{
            _=Session(c,actor());var input=await Read<TrustFileSelection>(c);byte[] bytes=PublicFile(input.Path,65536);var doc=ReadUniqueJson(bytes);
            if(input.Kind=="anchor"){
                string authority=doc.GetProperty("authority_id").GetString()??"",organization=doc.GetProperty("organization_id").GetString()??"";
                byte[] key=JsonOctets(doc.GetProperty("issuer_public_key"),32);
                if(!Id(authority)||!Id(organization)||key.Length!=32)throw new InvalidDataException();
                return Results.Ok(new{input.Path,sha256=Hash(bytes),authorityId=authority,organizationId=organization,publicKeySha256=Hash(key),chainVerified=false});
            }
            if(input.Kind=="checkpoint"){
                ulong revision=doc.GetProperty("revision").GetUInt64();string hash=doc.GetProperty("publication_sha256").GetString()??"";
                if(revision==0||hash.Length!=64||!hash.All(ch=>char.IsAsciiDigit(ch)||ch is >= 'a' and <= 'f'))throw new InvalidDataException();
                return Results.Ok(new{input.Path,sha256=Hash(bytes),revision,publicationSha256=hash,chainVerified=false});
            }
            throw new InvalidDataException("explicit file kind required");
        });
        app.MapPost("/api/v1/policy-authoring/trust/prepare",async(HttpContext c)=>{
            string who=actor(),session=Session(c,who);var selection=await Read<TrustSelection>(c);var (floor,key)=CheckTrust(authorityRoot,selection);
            await VerifyIndependent(authorityRoot,selection,runAuthority,c.RequestAborted);
            byte[] data=JsonSerializer.SerializeToUtf8Bytes(selection,CliJson);string digest=FreshReview("KERMARIA-INDEPENDENT-TRUST-REVIEW-V1",Hash(Encoding.UTF8.GetBytes(who+"\0"+Hash(data))));
            foreach(var pair in TrustReviews)if(pair.Value.Expires<=DateTimeOffset.UtcNow)TrustReviews.TryRemove(pair.Key,out _);
            if(TrustReviews.Count>=128&&!TrustReviews.ContainsKey(session))return Results.StatusCode(429);
            TrustReviews[session]=new(who,Hash(data),digest,DateTimeOffset.UtcNow.AddMinutes(2));
            return Results.Ok(new{confirmationSha256=digest,selection,checkpoint=new{revision=floor.GetProperty("revision").GetUInt64(),publicationSha256=floor.GetProperty("publication_sha256").GetString()},publicKeySha256=key,pinsVerified=true,chainVerified=true,independentCustodyVerified=false});
        });
        app.MapPost("/api/v1/policy-authoring/trust/confirm",async(HttpContext c)=>{
            string who=actor(),session=Session(c,who);var input=await Read<TrustConfirmation>(c);
            return await EngineProvisionApi.WithEnginePolicyGate(async ()=>{
            if(EngineProvisionApi.HasPendingIndexedPolicyChange(Path.GetDirectoryName(authorityRoot)!))
                return Results.Conflict(new{error="indexed_policy_change_pending"});
            if(!TrustReviews.TryRemove(session,out var pending)||pending.Actor!=who||pending.Expires<=DateTimeOffset.UtcNow||pending.ConfirmationSha256!=input.ConfirmationSha256||pending.RequestSha256!=Hash(JsonSerializer.SerializeToUtf8Bytes(input.Selection,CliJson)))return Results.Conflict(new{error="review_expired_or_changed"});
            _=CheckTrust(authorityRoot,input.Selection);
            await VerifyIndependent(authorityRoot,input.Selection,runAuthority,c.RequestAborted);
            if(!OperatingSystem.IsWindows())throw new InvalidDataException("Windows required");
            string dir=AuthorityDirectory(authorityRoot,input.Selection.AuthorityId);
            string name="trust-registration-"+DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmssfffffff",System.Globalization.CultureInfo.InvariantCulture)+"-"+Guid.NewGuid().ToString("N")+".json";
            string path=Path.Combine(dir,name);var record=new TrustRegistration("kermaria-independent-trust-registration-v1",input.Selection,who,DateTimeOffset.UtcNow);
            byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(record,InputJson);
            using(var f=new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity())){f.Write(bytes);f.Flush(true);}
            StorageSecurity.Verify(path,false);return Results.Ok(new{registered=true,chainVerified=true});
            },c.RequestAborted);
        });
        app.MapPost("/api/v1/policy-authoring/storage/prepare",async(HttpContext c)=>{
            _=Session(c,actor());
            return await EngineProvisionApi.WithEnginePolicyGate(()=>{
            if(!OperatingSystem.IsWindows()||!Path.IsPathFullyQualified(authorityRoot)||authorityRoot.StartsWith(@"\\"))throw new InvalidDataException("local Windows authority root required");
            StorageSecurity.Verify(Path.GetDirectoryName(Path.GetFullPath(authorityRoot))??throw new InvalidDataException(),false);
            StorageSecurity.EnsurePrivateDirectory(authorityRoot,machineOwned:true);
            string publications=Path.Combine(authorityRoot,"publications");CustodianStorage(publications,true,true);
            string lockPath=Path.Combine(publications,"issuer.lock");CustodianStorage(lockPath,false,true);
            return Task.FromResult(Results.Ok(new{authorityRoot,publications,storagePrepared=true,issuerCreated=false,trustInstalled=false}));
            },c.RequestAborted);
        });
        app.MapPost("/api/v1/policy-authoring/context",(HttpContext c)=>{
            string who=actor();_=Session(c,who);
            if(!OperatingSystem.IsWindows())throw new InvalidDataException("Windows required");
            using var identity=WindowsIdentity.GetCurrent();
            return Results.Ok(new{owner=who,custodianSid=identity.User?.Value??throw new InvalidDataException(),maximumApprovalSeconds=4*60*60,maximumPolicySeconds=7*24*60*60,
                authorityRoot,trustInstalled=false});
        });
        app.MapPost("/api/v1/policy-authoring/certificate/select",async(HttpContext c)=>{
            _=Session(c,actor());var input=await Read<CertificateSelection>(c);
            var (metadata,der)=ReadCertificate(input.CertificatePath);
            if(metadata.CertificateAuthority||der.Length>8192)throw new InvalidDataException("bounded leaf certificate required");
            return Results.Ok(new{certificateDer=der.Select(b=>(int)b).ToArray(),certificateSha256=metadata.Sha256.ToLowerInvariant(),
                metadata.Subject,metadata.NotAfter,chainValidated=false,certificateModeGranted=false});
        });
        app.MapPost("/api/v1/policy-authoring/certificate/import",async(HttpContext c)=>{
            _=Session(c,actor());var input=await Read<CertificateUpload>(c);
            var (metadata,der)=ChooseCertificate(null,input.CertificateDerBase64,true);
            if(metadata is null||metadata.CertificateAuthority||der.Length>8192)throw new InvalidDataException("bounded leaf certificate required");
            return Results.Ok(new{certificateDer=der.Select(b=>(int)b).ToArray(),certificateSha256=metadata.Sha256.ToLowerInvariant(),
                metadata.Subject,metadata.NotAfter,chainValidated=false,certificateModeGranted=false});
        });
        app.MapPost("/api/v1/policy-authoring/revocation-review/hash",async(HttpContext c)=>{
            _=Session(c,actor());var review=await Read<RevocationReview>(c);
            return Results.Ok(new{reviewSha256=HashRevocationReview(review),review.Scope,
                excludedAuthorityCount=review.ExcludedAuthoritySha256.Length,requiredRevokedSubjectCount=review.RequiredRevokedSubjects.Length,
                completenessVerified=false});
        });
        app.MapPost("/api/v1/policy-authoring/profile/prepare",async(HttpContext c)=>{
            string who=actor(),session=Session(c,who);var input=await Read<ProfileInput>(c);
            var (profile,root,server,client)=BuildProfile(input);
            byte[] exactProfile=JsonSerializer.SerializeToUtf8Bytes(profile);
            byte[] document=JsonSerializer.SerializeToUtf8Bytes(new{Mode="ACTIVE_CANDIDATE",Profiles=new[]{profile}});
            if(document.Length>65536)throw new InvalidDataException("client profile exceeds the client size limit");
            string profileSha=Hash(exactProfile);
            string digest=FreshReview("KERMARIA-CLIENT-PROFILE-REVIEW-V1",Hash(Encoding.UTF8.GetBytes(who+"\0"+Path.GetFullPath(authorityRoot)+"\0"+JsonSerializer.Serialize(input)+"\0"+Convert.ToBase64String(document))));
            foreach(var pair in ProfileReviews)if(pair.Value.Expires<=DateTimeOffset.UtcNow)ProfileReviews.TryRemove(pair.Key,out _);
            if(ProfileReviews.Count>=128&&!ProfileReviews.ContainsKey(session))return Results.StatusCode(429);
            ProfileReviews[session]=new(who,digest,profile.Id,profileSha,document,input,DateTimeOffset.UtcNow.AddMinutes(2));
            return Results.Ok(new{profileId=profile.Id,profileSha256=profileSha,confirmationSha256=digest,
                rootCertificate=root,serverCertificate=server,clientCertificate=client,
                additionalServerCertificateSha256=profile.TlsEndpoints![0].AdditionalServerCertificateSha256,
                tlsFallbacks=profile.TlsEndpoints.Skip(1).Select(e=>new{address=e.Address,port=e.Port,serverCertificateSha256=e.ServerCertificateSha256??server.Sha256,inheritsPrimary=e.ServerCertificateSha256 is null,additionalServerCertificateSha256=e.AdditionalServerCertificateSha256}).ToArray(),
                certificateChainValidated=false,serverNameValidated=false,clientInstalled=false,policySigned=false,
                clientCompatibilityVerified=false,commercialCertificateRequiresKvp5=input.Authentication=="CommercialCertificate",
                sharedRootRequiredForServerAndClient=input.Authentication=="CommercialCertificate",rootEmbedded=input.EmbedRoot,
                rootImportedToSystem=false});
        });
        app.MapPost("/api/v1/policy-authoring/profile/confirm",async(HttpContext c)=>{
            string who=actor(),session=Session(c,who);var input=await Read<ProfileConfirmation>(c);
            if(!OperatingSystem.IsWindows())throw new InvalidDataException("Windows required");
            if(!ProfileReviews.TryRemove(session,out var p)||p.Actor!=who||p.Expires<=DateTimeOffset.UtcNow||p.Digest!=input.ConfirmationSha256)return Results.Conflict(new{error="review_expired_or_changed"});
            var (current,_,_,_)=BuildProfile(p.Input);
            if(Hash(JsonSerializer.SerializeToUtf8Bytes(current with {Id=p.ProfileId}))!=p.ProfileSha256)
                throw new InvalidDataException("prepared profile changed");
            StorageSecurity.EnsurePrivateDirectory(authorityRoot,machineOwned:true);
            string directory=Path.Combine(authorityRoot,"client-profiles");StorageSecurity.EnsurePrivateDirectory(directory,machineOwned:true);
            string path=Path.Combine(directory,"profile-"+Guid.NewGuid().ToString("N")+".json");
            using(var f=new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity())){f.Write(p.Document);f.Flush(true);}
            StorageSecurity.Verify(path,false);
            return Results.Ok(new{profilePath=path,profileSha256=p.ProfileSha256,documentSha256=Hash(p.Document),
                profileDocumentBase64=Convert.ToBase64String(p.Document),downloadFileName="kermaria-profile.json",
                clientInstalled=false,policySigned=false,rootImportedToSystem=false});
        });
        app.MapPost("/api/v1/policy-authoring/hash",async(HttpContext c)=>{
            _=Session(c,actor());var policy=await Read<Policy>(c);return await Run(new{action="hash_policy",policy},c);
        });
        app.MapPost("/api/v1/policy-authoring/prepare",async(HttpContext c)=>{
            string who=actor(),session=Session(c,who);var request=await Read<AuthoringRequest>(c);
            byte[] requestBytes=JsonSerializer.SerializeToUtf8Bytes(request,CliJson);
            byte[] output=await runAuthority(JsonSerializer.SerializeToUtf8Bytes(Payload(request,authorityRoot,who,false,null),CliJson),c.RequestAborted);
            using var response=JsonDocument.Parse(output);string digest=response.RootElement.GetProperty("confirmationSha256").GetString()??throw new InvalidDataException();
            if(digest.Length!=64||!digest.All(ch=>char.IsAsciiDigit(ch)||ch is >= 'a' and <= 'f'))throw new InvalidDataException();
            foreach(var pair in PendingReviews)if(pair.Value.Expires<=DateTimeOffset.UtcNow)PendingReviews.TryRemove(pair.Key,out _);
            if(PendingReviews.Count>=128&&!PendingReviews.ContainsKey(session))return Results.StatusCode(429);
            string reviewDigest=FreshReview("KERMARIA-POLICY-REVIEW-V1",Hash(Encoding.UTF8.GetBytes(who+"\0"+Hash(requestBytes)+"\0"+digest)));
            PendingReviews[session]=new(who,Hash(requestBytes),reviewDigest,DateTimeOffset.UtcNow.AddMinutes(2),digest);
            var outputNode=System.Text.Json.Nodes.JsonNode.Parse(output)?.AsObject()??throw new InvalidDataException();outputNode["confirmationSha256"]=reviewDigest;
            return Results.Json(outputNode);
        });
        app.MapPost("/api/v1/policy-authoring/confirm",async(HttpContext c)=>{
            string who=actor(),session=Session(c,who);var input=await Read<Confirmation>(c);
            async Task<IResult> Confirm(){
                if(input.Request.Publication is not null&&EngineProvisionApi.HasPendingIndexedPolicyChange(Path.GetDirectoryName(authorityRoot)!))
                    return Results.Conflict(new{error="indexed_policy_change_pending"});
                if(!PendingReviews.TryRemove(session,out var pending)||pending.Actor!=who||pending.Expires<=DateTimeOffset.UtcNow||
                    pending.ConfirmationSha256!=input.ConfirmationSha256||pending.RequestSha256!=Hash(JsonSerializer.SerializeToUtf8Bytes(input.Request,CliJson)))return Results.Conflict(new{error="review_expired_or_changed"});
                return await Run(Payload(input.Request,authorityRoot,who,true,pending.CliSha256??throw new InvalidDataException()),c);
            }
            return await EngineProvisionApi.WithEnginePolicyGate(Confirm,c.RequestAborted);
        });
    }
}
