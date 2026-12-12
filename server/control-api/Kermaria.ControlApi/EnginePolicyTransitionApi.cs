using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;
using System.ServiceProcess;

public static partial class EngineProvisionApi
{
    sealed record TransitionRequest(string OrganizationId,string AuthorityId,string Reason,bool EnableDirectoryAuthentication=false,
        Guid? PreparedRebindId=null,string? ExpectedPolicySha256=null,bool StartWhenStopped=false);
    sealed record TransitionConfirmation(string ReviewId,string ConfirmationSha256,bool AcceptInterruption);
    sealed record DirectoryTransition(string TokenCandidate,string TokenSha256,byte[] PipeConfig,ulong ConfigurationRevision);
    sealed record PipeRepin(byte[] Previous,byte[] Next);
    sealed record Transition(string Actor,string Session,DateTimeOffset Expires,string Root,string Directory,string Digest,
        byte[] OldEngine,byte[] OldHost,byte[] OldMarker,byte[] NewEngine,byte[] NewHost,byte[] NewMarker,ulong Revision,string PolicySha256,string OrganizationId,string AuthorityId,string Reason,DirectoryTransition? DirectoryAuth,Guid? PreparedRebindId,bool StartWhenStopped,Payload Package,PipeRepin? BrokerPipe, bool LocalAuthorityMigration = false, bool OrdinaryLocalRights = false, bool LiveLocalPreflight = false, bool LiveLocalWithdrawal = false, bool LiveSubjectNetworks = false);
    static readonly ConcurrentDictionary<string,Transition> Transitions=new();
    const int CommercialPolicyDocumentLimit = 1_048_576;
    static string SessionBinding(HttpContext context,string who){string value=context.Request.Cookies["kermaria_admin"]??context.Request.Headers.Authorization.ToString();if(string.IsNullOrWhiteSpace(who)||string.IsNullOrWhiteSpace(value))throw new InvalidDataException();return Hash(Encoding.UTF8.GetBytes(who+"\0"+value));}
    static async Task<T> TransitionBody<T>(HttpContext context){
        if(!context.Request.HasJsonContentType()||context.Request.ContentLength is null or <1 or >8192)throw new InvalidDataException();
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);deadline.CancelAfter(TimeSpan.FromSeconds(10));
        using var bytes=new MemoryStream();byte[] chunk=new byte[1024];int count;
        while((count=await context.Request.Body.ReadAsync(chunk,deadline.Token))!=0){if(bytes.Length+count>8192)throw new InvalidDataException();bytes.Write(chunk,0,count);}
        using var doc=JsonDocument.Parse(bytes.ToArray());ConfigurationStore.Unique(doc.RootElement);
        return doc.Deserialize<T>(new JsonSerializerOptions(JsonSerializerDefaults.Web){UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true})??throw new InvalidDataException();
    }
    static void EnsureNoPendingPolicyTransition(string root,bool allowIndexedPolicyChange=false,string? exceptTransition=null){
        if(!allowIndexedPolicyChange&&HasPendingIndexedPolicyChange(root))throw new Refusal("indexed_policy_change_pending");
        if(!Directory.Exists(Dir(root)))return;
        StorageSecurity.Verify(Dir(root),false);
        foreach(string directory in Directory.EnumerateDirectories(Dir(root),"transition-*")){
            StorageSecurity.Verify(directory,false);
            if(!string.Equals(directory,exceptTransition,StringComparison.OrdinalIgnoreCase)&&
                File.Exists(Path.Combine(directory,"pending.json"))&&!File.Exists(Path.Combine(directory,"resolved.json")))throw new Refusal("policy_transition_recovery_required");
        }
    }
    internal static string? InstalledCatalogAuthority(string root, string organization)
    {
        try
        {
            var owner = Owner(root);
            byte[] configuration = Read(EngineConfig(root), 65536, true);
            if (!Equal(Hash(configuration), owner.EngineConfigSha256)) return null;
            using var json = JsonDocument.Parse(configuration);
            ConfigurationStore.Unique(json.RootElement);
            if (json.RootElement.GetProperty("policy_organization").GetString() != organization) return null;
            string? history = json.RootElement.GetProperty("production_authority").GetProperty("history").GetString();
            return CatalogAuthorityForHistory(root, history);
        }
        catch (Exception error) when (Known(error) || error is FormatException) { return null; }
    }
    private static string? CatalogAuthorityForHistory(string root, string? history)
    {
        if (!Local(history)) return null;
        string catalog = Path.Combine(root, "policy-authority", "authorities");
        var parts = Path.GetRelativePath(catalog, history!).Split(Path.DirectorySeparatorChar);
        return (parts is [_, "publications", _] or [_, "custody", "publications", _]) && ProductConfiguration.Id(parts[0])
            ? parts[0] : null;
    }
    internal static async Task<IResult> WithEnginePolicyGate(Func<Task<IResult>> operation, CancellationToken stop)
    {
        if (!await Gate.WaitAsync(0, stop)) return Results.Conflict(new { error = "operation_in_progress" });
        try { return await operation(); }
        finally { Gate.Release(); }
    }
    static void CheckPolicyLifetime(byte[] candidate){
        using var config=JsonDocument.Parse(candidate);
        using var policy=JsonDocument.Parse(Read(config.RootElement.GetProperty("policy_document").GetString()!,1048576,false));
        ConfigurationStore.Unique(policy.RootElement);
        ulong now=checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        if(policy.RootElement.GetProperty("issued_at").GetUInt64()>now||policy.RootElement.GetProperty("expires_at").GetUInt64()<=now+180)throw new Refusal("policy_lifetime_too_short_for_transition");
    }
    static void ReplaceExact(string path,byte[] expected,byte[] replacement){
        if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(Read(path,65536,true)),SHA256.HashData(expected)))throw new Refusal("live_configuration_changed");
        string temporary=path+"."+Guid.NewGuid().ToString("N")+".pending";Write(temporary,replacement);File.Move(temporary,path,true);
    }
    static JsonObject RepinHost(byte[] current,Payload package)
    {
        var host=JsonNode.Parse(current)!.AsObject();
        if(host["schema"]?.GetValue<string>()!="kermaria-commercial-engine-host-v1"||
           !Equal(host["enginePath"]?.GetValue<string>()??"",package.Engine)||
           !Equal(host["manifestPath"]?.GetValue<string>()??"",package.Manifest)||
           !Equal(host["signerSha256"]?.GetValue<string>()??"",package.Signer))
            throw new Refusal("package_identity_changed");
        host["engineSha256"]=package.EngineHash;
        host["manifestSha256"]=package.ManifestHash;
        return host;
    }
    static byte[] RepinExistingBroker(byte[] candidate,Payload package)
    {
        var next=JsonNode.Parse(candidate)!.AsObject();
        var authentication=next["authentication"]!.AsObject();
        if(!UsesDirectoryBroker(authentication["type"]?.GetValue<string>()))return candidate;
        if(!Equal(authentication["broker_executable"]?.GetValue<string>()??"",package.Management))
            throw new Refusal("package_broker_identity_changed");
        if(Equal(authentication["broker_executable_sha256"]?.GetValue<string>()??"",package.ManagementHash))
            return candidate;
        authentication["broker_executable_sha256"]=package.ManagementHash;
        return JsonSerializer.SerializeToUtf8Bytes(next);
    }
    static PipeRepin? PrepareBrokerPipeRepin(string root,byte[] engine,byte[] host,Owned owner,Payload package)
    {
        if(owner.PipeConfigSha256 is null)return null;
        byte[] previous=Read(PipeConfig(root),8192,true);
        using var policy=JsonDocument.Parse(engine);
        using var oldHost=JsonDocument.Parse(host);
        var pipe=JsonNode.Parse(previous)!.AsObject();
        string name=PipeSuffix(policy.RootElement.GetProperty("authentication").GetProperty("pipe_name").GetString()??"");
        if(!Equal(Hash(previous),owner.PipeConfigSha256)||pipe["pipeName"]?.GetValue<string>()!=name||
           !Equal(pipe["enginePath"]?.GetValue<string>()??"",package.Engine)||
           !Equal(pipe["engineSha256"]?.GetValue<string>()??"",oldHost.RootElement.GetProperty("engineSha256").GetString()??""))
            throw new Refusal("package_broker_configuration_changed");
        if(Equal(pipe["engineSha256"]!.GetValue<string>(),package.EngineHash))return null;
        pipe["engineSha256"]=package.EngineHash;
        return new(previous,JsonSerializer.SerializeToUtf8Bytes(pipe));
    }
    static DirectoryAuthentication RequireDirectoryConfiguration(string root,string org)
    {
        var configured=new DirectoryAuthenticationStore(root).Read(org);
        if(!configured.Enabled)throw new Refusal("directory_authentication_not_configured");
        return configured;
    }
    static byte[] ReadPreparedRebind(string root,Guid id,string actor,byte[] previous,string organization,IReadOnlyDictionary<string,string> policy)
    {
        if(id==Guid.Empty)throw new Refusal("prepared_rebind_id_invalid");
        string directory=Path.Combine(root,"engine-preparation-"+id.ToString("N"));
        StorageSecurity.Verify(directory,false);
        using var receipt=JsonDocument.Parse(Read(Path.Combine(directory,"READY.json"),8192,true));
        ConfigurationStore.Unique(receipt.RootElement);
        byte[] prepared=EngineSource(Path.Combine(directory,"engine.json"),root);
        if(receipt.RootElement.GetProperty("actor").GetString()!=actor||
           receipt.RootElement.GetProperty("serviceInstalled").GetBoolean()||
           !Equal(receipt.RootElement.GetProperty("engineConfigSha256").GetString()??"",Hash(prepared)))
            throw new Refusal("prepared_rebind_receipt_mismatch");
        CommercialPolicyAuthoringApi.ValidatePreparedDirectoryRebind(previous,prepared,organization,directory,policy);
        using var newConfig=JsonDocument.Parse(prepared);
        using var oldConfig=JsonDocument.Parse(previous);
        var target=newConfig.RootElement;
        var current=oldConfig.RootElement;
        foreach(string path in new[]{target.GetProperty("policy_state").GetString()!,
                     target.GetProperty("administration").GetProperty("journal_file").GetString()!})
            if(new FileInfo(path).Length!=0)throw new Refusal("prepared_rebind_journal_already_used");
        byte[] oldKey=Read(current.GetProperty("policy_journal_key").GetString()!,32,true);
        try{
            byte[] newKey=Read(target.GetProperty("policy_journal_key").GetString()!,32,true);
            try{
                if(oldKey.Length!=32||newKey.Length!=32||CryptographicOperations.FixedTimeEquals(oldKey,newKey))
                    throw new Refusal("prepared_rebind_key_not_independent");
            }finally{CryptographicOperations.ZeroMemory(newKey);}
        }finally{CryptographicOperations.ZeroMemory(oldKey);}
        using var serverCertificate=CommercialControl.ManagementCertificate(target.GetProperty("server_certificate_sha256").GetString()!);
        byte[] probe=RandomNumberGenerator.GetBytes(32);
        using var rsa=serverCertificate.GetRSAPrivateKey();
        using var ecdsa=serverCertificate.GetECDsaPrivateKey();
        if(rsa is RSACng) _=rsa.SignData(probe,HashAlgorithmName.SHA256,RSASignaturePadding.Pss);
        else if(ecdsa is ECDsaCng) _=ecdsa.SignData(probe,HashAlgorithmName.SHA256);
        else throw new Refusal("prepared_rebind_server_cng_key_unavailable");
        return prepared;
    }
    static void RequireUnusedBrokerFiles(string root)
    {
        if(File.Exists(Token(root))||File.Exists(PipeConfig(root)))throw new Refusal("directory_broker_files_exist");
    }
    static byte[] DirectoryCandidate(byte[] candidate,string root,string id)
    {
        string executable=Environment.ProcessPath??throw new Refusal("management_executable_unavailable");
        return CommercialPolicyAuthoringApi.BuildDirectoryAuthenticationCandidate(candidate,
            @"\\.\pipe\KermariaDirectory-"+id,Token(root),executable,Hash(Read(executable,268435456,false)));
    }
    static DirectoryTransition PrepareDirectoryTransition(string root,string org,string directory,byte[] next,Payload payload)
    {
        var configuration=RequireDirectoryConfiguration(root,org);
        RequireUnusedBrokerFiles(root);
        using var config=JsonDocument.Parse(next);
        var document=config.RootElement.GetProperty("policy_document").GetString()!;
        using var policy=JsonDocument.Parse(Read(document,1048576,false));
        ConfigurationStore.Unique(policy.RootElement);
        if(!policy.RootElement.TryGetProperty("subject_bindings",out var subjects)||subjects.ValueKind!=JsonValueKind.Array||
           !subjects.EnumerateArray().Any(subject=>subject.GetProperty("organization_id").GetString()==org &&
               subject.GetProperty("allowed_modes").GetArrayLength()>0))
            throw new Refusal("signed_directory_grant_required");
        string candidateToken=Path.Combine(directory,"broker.candidate.token");
        byte[] random=RandomNumberGenerator.GetBytes(32),token=Encoding.ASCII.GetBytes(Convert.ToHexString(random));
        try{
            Write(candidateToken,token);
            string pipe=PipeSuffix(config.RootElement.GetProperty("authentication").GetProperty("pipe_name").GetString()!);
            byte[] pipeConfig=JsonSerializer.SerializeToUtf8Bytes(new{pipeName=pipe,enginePath=payload.Engine,engineSha256=payload.EngineHash});
            return new(candidateToken,Hash(token),pipeConfig,configuration.Revision);
        }finally{CryptographicOperations.ZeroMemory(random);CryptographicOperations.ZeroMemory(token);}
    }
    static byte[] ReadTransitionToken(DirectoryTransition auth)
    {
        byte[] token=Read(auth.TokenCandidate,64,true);
        if(token.Length==64&&Hash(token)==auth.TokenSha256)return token;
        CryptographicOperations.ZeroMemory(token);
        throw new Refusal("directory_broker_candidate_changed");
    }
    static async Task CheckTransitionCandidate(Payload payload,string candidate,string root,DirectoryTransition? auth,
        bool allowExpiredListeners = false)
    {
        byte[] bytes=EngineSource(candidate,root);
        if(auth is null){await Check(payload,candidate,allowExpiredListeners);return;}
        byte[] token=ReadTransitionToken(auth);
        CryptographicOperations.ZeroMemory(token);
        var check=JsonNode.Parse(bytes)!.AsObject();
        check["authentication"]!["token_file"]=auth.TokenCandidate;
        string checkPath=Path.Combine(Path.GetDirectoryName(candidate)!,"broker-check-"+Guid.NewGuid().ToString("N")+".json");
        Write(checkPath,JsonSerializer.SerializeToUtf8Bytes(check));
        try{await Check(payload,checkPath);}
        finally{File.Delete(checkPath);}
    }

    // The existing Rust command retains policy/signature/time checks but omits
    // two journals held exclusively by a live engine. It refuses indexed and
    // independent-custodian configurations; do not broaden that contract.
    internal static bool SupportsLiveLocalTransitionPreflight(byte[] candidate)
    {
        using var document = JsonDocument.Parse(candidate);
        ConfigurationStore.Unique(document.RootElement);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("mode", out var mode) || mode.ValueKind != JsonValueKind.String || mode.GetString() != "COMMERCIAL" ||
            !root.TryGetProperty("production_authority", out var authority) || authority.ValueKind != JsonValueKind.Object)
            return false;
        return (!authority.TryGetProperty("publication_directory", out var publication) || publication.ValueKind == JsonValueKind.Null) &&
            (!root.TryGetProperty("startup_checkpoint_custodian", out var custodian) || custodian.ValueKind == JsonValueKind.Null);
    }

    internal enum SubjectNetworkTransition { Other, LiveSuccessor, RefusedSuccessor }

    internal static SubjectNetworkTransition ClassifySubjectNetworkTransition(byte[] previous, byte[] next, ulong now)
    {
        var before = JsonNode.Parse(previous) as JsonObject;
        var after = JsonNode.Parse(next) as JsonObject;
        if (before?["router"] is not JsonObject beforeRouter || after?["router"] is not JsonObject afterRouter ||
            JsonNode.DeepEquals(beforeRouter["subject_networks"] ?? new JsonArray(), afterRouter["subject_networks"] ?? new JsonArray()))
            return SubjectNetworkTransition.Other;
        bool live = before["lab_only"]?.GetValue<bool>() == false && after["lab_only"]?.GetValue<bool>() == false &&
            before["revision"]?.GetValue<ulong>() is ulong revision && revision != ulong.MaxValue &&
            after["revision"]?.GetValue<ulong>() == revision + 1 &&
            before["issued_at"]?.GetValue<ulong>() is ulong issued &&
            before["expires_at"]?.GetValue<ulong>() is ulong expiry && now >= issued && now < expiry &&
            after["issued_at"]?.GetValue<ulong>() is ulong nextIssued && nextIssued >= issued && nextIssued <= now &&
            after["expires_at"]?.GetValue<ulong>() is ulong nextExpiry && nextExpiry >= expiry;
        beforeRouter.Remove("subject_networks");
        afterRouter.Remove("subject_networks");
        foreach (string field in new[] { "revision", "issued_at", "expires_at" })
        {
            before.Remove(field);
            after.Remove(field);
        }
        if (!JsonNode.DeepEquals(before, after)) return SubjectNetworkTransition.Other;
        return live ? SubjectNetworkTransition.LiveSuccessor : SubjectNetworkTransition.RefusedSuccessor;
    }

    private static bool IsLiveSubjectNetworkPlan(byte[] oldEngine, byte[] nextDocument)
    {
        using var config = JsonDocument.Parse(oldEngine);
        if (!config.RootElement.TryGetProperty("policy_document", out var path) || path.GetString() is not { } previous || !Local(previous))
            return false;
        return ClassifySubjectNetworkTransition(Read(previous, CommercialPolicyDocumentLimit, false), nextDocument,
            checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())) switch
        {
            SubjectNetworkTransition.LiveSuccessor => true,
            SubjectNetworkTransition.RefusedSuccessor => throw new Refusal("subject_network_live_successor_refused"),
            _ => false
        };
    }
    static void RemoveExactIfPresent(string path,string expected)
    {
        if(!File.Exists(path))return;
        byte[] bytes=Read(path,8192,true);
        try{if(Hash(bytes)!=expected)throw new Refusal("directory_broker_material_changed");File.Delete(path);}
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }
    sealed record IndexedStageRequest(string OrganizationId, string AuthorityId, ulong Revision,
        string PolicySha256, string TrustSha256, string Reason, bool AcceptSessionInterruption = false);

    static void StageImmutableHistory(string directory, string path, byte[] history)
    {
        StorageSecurity.Verify(directory, false);
        if (File.Exists(path))
        {
            if (!CryptographicOperations.FixedTimeEquals(Read(path, 16 * 1024 * 1024, false), history))
                throw new Refusal("indexed_history_conflict");
            return;
        }
        string temporary = Path.Combine(directory, ".stage-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            Write(temporary, history);
            if (!MoveIndexedFile(temporary, path, MoveWriteThrough))
            {
                int error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                if (!File.Exists(path))
                    throw new IOException("Immutable indexed history was not published", new System.ComponentModel.Win32Exception(error));
                if (!CryptographicOperations.FixedTimeEquals(Read(path, 16 * 1024 * 1024, false), history))
                    throw new Refusal("indexed_history_conflict");
            }
            StorageSecurity.Verify(path, false);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private sealed record IndexedStageResult(bool Legacy, bool Observed, bool CustodianConfigured, bool SessionInterruptionRequired = false);

    static async Task<IResult> StageIndexedPolicy(HttpContext context, ConfigurationStore store, string root, Func<string> actor)
    {
        if (!await Gate.WaitAsync(0, context.RequestAborted)) return Results.Conflict(new { ok = false, reason = "operation_in_progress" });
        try
        {
            var input = await TransitionBody<IndexedStageRequest>(context);
            string who = actor(); _ = SessionBinding(context, who);
            var result = await StageIndexedPolicyCore(input, store, root, who, context.RequestAborted);
            if (result.Legacy) return Results.Ok(new { ok = true, mode = "legacy" });
            return Results.Ok(new { ok = true, mode = "indexed", staged = true, applied = result.Observed,
                applicationState = result.Observed ? "applied" : "pending", engineVerified = result.Observed,
                custodianConfigured = result.CustodianConfigured, sessionInterruptionRequired = result.SessionInterruptionRequired,
                policyRevision = input.Revision, policySha256 = input.PolicySha256 });
        }
        catch (Exception e) when (Known(e) || e is HttpRequestException)
        {
            return Results.Conflict(new { ok = false, reason = e is Refusal ? e.Message : "indexed_staging_failed" });
        }
        finally { Gate.Release(); }
    }

    internal static async Task<bool> StageAutomaticRenewal(string root, ConfigurationStore store,
        AutomaticRenewalSettings settings, AutomaticRenewalTarget target, CancellationToken stop)
    {
        if (!await Gate.WaitAsync(0, stop)) return false;
        try
        {
            if (settings.LocalCustody || !target.Valid || target.TrustAnchorSha256 != settings.TrustAnchorSha256 ||
                LoadAutomaticRenewalSettings(root) != settings || !HasStandaloneRenewalAuthority(root, store))
                throw new Refusal("automatic_renewal_scope_changed");
            var input = new IndexedStageRequest(settings.OrganizationId, settings.AuthorityId, target.Revision,
                target.PolicySha256, settings.TrustAnchorSha256, "Time-only policy renewal under local delegation");
            var result = await StageIndexedPolicyCore(input, store, root, settings.Owner, stop, target, settings.CustodianServerCertificateSha256);
            if (result.Legacy || !result.CustodianConfigured)
                throw new Refusal("automatic_renewal_requires_indexed_custody");
            return result.Observed;
        }
        finally { Gate.Release(); }
    }

    static async Task<IndexedStageResult> StageIndexedPolicyCore(IndexedStageRequest input, ConfigurationStore store,
        string root, string who, CancellationToken stop, AutomaticRenewalTarget? automatic = null, string? expectedCustodianPin = null)
    {
        if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
        EnsureNoPendingPolicyTransition(root,allowIndexedPolicyChange:true);
        var accepted = LoadRightsApplication(root) is { Pending: true } application ? application : null;
        if (accepted is not null && (accepted.LocalCustody || automatic is not null || accepted.OrganizationId != input.OrganizationId ||
            accepted.AuthorityId != input.AuthorityId || accepted.Actor != who || accepted.Revision != input.Revision ||
            accepted.PolicySha256 != input.PolicySha256 || accepted.TrustSha256 != input.TrustSha256))
            throw new Refusal("confirmed_rights_application_pending");
        var pending = LoadIndexedPolicyChange(root) is { Completed: false } active ? active : null;
        if (pending is not null && (automatic is not null || pending.OrganizationId != input.OrganizationId ||
            pending.AuthorityId != input.AuthorityId || pending.Actor != who ||
            pending.Target.Revision != input.Revision || pending.PolicySha256 != input.PolicySha256))
            throw new Refusal("indexed_policy_change_pending");
        if (!ProductConfiguration.Id(input.OrganizationId) || !ProductConfiguration.Id(input.AuthorityId) ||
            !store.Read().Organizations.Any(o => o.Id == input.OrganizationId) || input.Revision == 0 ||
            input.PolicySha256 is null || input.TrustSha256 is null ||
            input.PolicySha256.Length != 64 || input.TrustSha256.Length != 64 ||
            !input.PolicySha256.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f') ||
            !input.TrustSha256.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f') ||
            string.IsNullOrWhiteSpace(input.Reason) || input.Reason.Length > 1024 || input.Reason.Any(char.IsControl))
            throw new Refusal("invalid_request");
        var owner = Owner(root); var payload = VerifyPayload();
        if (!Equal(owner.Command, Command(payload.Host, HostConfig(root)))) throw new Refusal("service_identity_changed");
        string engineScope = AdmissionScope(owner.OperationId, owner.EngineConfigSha256, input.OrganizationId);
        if (accepted is not null && accepted.Scope != engineScope)
            throw new Refusal("confirmed_rights_application_scope_changed");
        byte[] configBytes = Read(EngineConfig(root), 65536, true);
        if (!Equal(Hash(configBytes), owner.EngineConfigSha256)) throw new Refusal("owned_files_changed");
        using var config = JsonDocument.Parse(configBytes); ConfigurationStore.Unique(config.RootElement);
        var rootConfig = config.RootElement;
        if (rootConfig.GetProperty("policy_organization").GetString() != input.OrganizationId) throw new Refusal("organization_mismatch");
        var authority = rootConfig.GetProperty("production_authority");
        if (!authority.TryGetProperty("publication_directory", out var indexed))
        {
            if (pending is not null || accepted is not null) throw new Refusal("indexed_policy_change_scope_changed");
            return new(Legacy: true, Observed: false, CustodianConfigured: false);
        }
        string directory = indexed.GetString() ?? "";
        string anchor = authority.GetProperty("trust_anchor").GetString() ?? "";
        string checkpoint = authority.GetProperty("checkpoint").GetString() ?? "";
        string anchorHash = authority.GetProperty("trust_anchor_sha256").GetString() ?? "";
        string profile = authority.GetProperty("profile_sha256").GetString() ?? "";
        if (!Local(directory) || !Directory.Exists(directory) || !Local(anchor) || !Local(checkpoint) ||
            anchorHash != input.TrustSha256 || CatalogAuthorityForHistory(root, authority.GetProperty("history").GetString()) != input.AuthorityId)
            throw new Refusal("indexed_authority_mismatch");
        StorageSecurity.Verify(directory, false);
        byte[] floor = Read(checkpoint, 65536, false);
        var publication = await CommercialPolicyAuthoringApi.ResolveIndexedPublication(Path.Combine(root, "policy-authority"),
            input.OrganizationId, input.AuthorityId, input.Revision, input.PolicySha256, anchor, anchorHash, profile,
            checkpoint, floor, directory, RunPolicyAuthority, stop);
        if (!CryptographicOperations.FixedTimeEquals(floor, Read(checkpoint, 65536, false)) ||
            !CryptographicOperations.FixedTimeEquals(configBytes, Read(EngineConfig(root), 65536, true)))
            throw new Refusal("indexed_scope_changed");
        if (automatic is not null)
        {
            var localFloor = JsonSerializer.Deserialize<IndexedCheckpoint>(floor, CommercialCheckpointClient.Json);
            if (localFloor is not { Valid: true } ||
                (localFloor.Revision != automatic.PreviousRevision && localFloor.Revision != automatic.Revision) ||
                !MatchesIndexedAutomaticRenewal(publication.History, automatic, checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())))
                throw new Refusal("automatic_renewal_candidate_mismatch");
            if (!File.Exists(Path.Combine(root, "checkpoint-custodian-client.json")))
                throw new Refusal("checkpoint_custodian_configuration_required");
        }
        var installedFloor = JsonSerializer.Deserialize<IndexedCheckpoint>(floor, CommercialCheckpointClient.Json);
        if (installedFloor is not { Valid: true }) throw new Refusal("indexed_checkpoint_invalid");
        var target = new IndexedCheckpoint(publication.Revision, publication.PublicationSha256);
        if (accepted is not null)
        {
            if (installedFloor != accepted.Before && installedFloor != target)
                throw new Refusal("confirmed_rights_checkpoint_changed");
            expectedCustodianPin = accepted.CustodianPin;
        }
        var custody = automatic is null ? LoadConfiguredCheckpointCustodian(root, input.OrganizationId, input.AuthorityId, checkpoint) : null;
        if (pending is null && custody is not null && installedFloor != target && IndexedPolicyPair(publication.History) is { } scopedPair &&
            ClassifySubjectNetworkTransition(scopedPair.Previous, scopedPair.Next, checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
                != SubjectNetworkTransition.Other)
            throw new Refusal("subject_network_live_transition_requires_scoped_custody");
        string path = Path.Combine(directory, $"revision-{publication.Revision:00000000000000000000}-{publication.PublicationSha256}.json");
        string op = Guid.NewGuid().ToString("N");
        Audit(root, op, "indexed-stage-prepared", who, input.Reason);
        StageImmutableHistory(directory, path, publication.History);
        var admin = rootConfig.GetProperty("administration");
        var engine = new IndexedPolicyEngine(engineScope,
            admin.GetProperty("port").GetInt32(), admin.GetProperty("control_token_file").GetString() ?? "");
        IndexedPolicyChange? change = null;
        if (pending is not null || custody is not null && installedFloor != target)
        {
            var pair = IndexedPolicyPair(publication.History) ?? throw new Refusal("indexed_policy_change_requires_exact_successor");
            bool timeOnly = IsIndexedTimeOnlyChange(pair.Previous, pair.Next,
                checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()), allowExpiredPredecessor: true);
            if (pending is not null || !timeOnly)
            {
                if (!HasStandaloneRenewalAuthority(root, store))
                    throw new Refusal("indexed_policy_change_ha_unsupported");
                if (custody is null) throw new Refusal("indexed_policy_change_custody_unavailable");
                if (expectedCustodianPin is not null && custody.ServerCertificateSha256 != expectedCustodianPin)
                    throw new Refusal("indexed_policy_change_custody_changed");
                var source = ReadInstalledIndexedAuthority(root, input.OrganizationId, input.AuthorityId)
                    ?? throw new Refusal("indexed_policy_change_scope_changed");
                RequireConfiguredStartupCustodian(source.StartupCustodian, custody, custody.ServerCertificateSha256);
                if (pending is null && !input.AcceptSessionInterruption)
                    return new(Legacy: false, Observed: false, CustodianConfigured: true, SessionInterruptionRequired: true);
                change = await QuiesceIndexedPolicyChange(root, input, installedFloor, target, Hash(pair.Previous).ToLowerInvariant(),
                    custody.ServerCertificateSha256, who, engine, pending, stop);
            }
        }
        var reconciled = await ReconcileIndexedCheckpoint(root, input.OrganizationId, input.AuthorityId, checkpoint,
            floor, configBytes, publication, op, who, input.Reason, stop, expectedCustodianPin, automatic, change);
        byte[] observedFloor = reconciled ?? floor;
        bool verified = false;
        using var checkpointJson = JsonDocument.Parse(Read(checkpoint, 65536, false));
        var current = checkpointJson.RootElement;
        if (current.GetProperty("revision").GetUInt64() == publication.Revision &&
            current.GetProperty("publication_sha256").GetString() == publication.PublicationSha256)
        {
            using var service = new ServiceController(ServiceName); service.Refresh();
            if (service.Status == ServiceControllerStatus.Running)
            {
                int attempts = reconciled is null ? 1 : 3;
                for (int attempt = 0; attempt < attempts && !verified; attempt++)
                {
                    if (attempt != 0) await Task.Delay(500, stop);
                    verified = await CommercialSessionsApi.ProbeAndSaveConnection(root, input.OrganizationId,
                            engine.Port, engine.ControlTokenFile,
                        who, input.Reason, stop, publication.Revision, publication.PolicySha256);
                }
            }
        }
        if (verified && (!CryptographicOperations.FixedTimeEquals(observedFloor, Read(checkpoint, 65536, false)) ||
            !CryptographicOperations.FixedTimeEquals(configBytes, Read(EngineConfig(root), 65536, true)))) verified = false;
        if (verified && change is not null) await CompleteIndexedPolicyChange(root, checkpoint, observedFloor, change, engine, stop);
        Audit(root, op, verified ? "indexed-stage-observed" : "indexed-stage-pending", who, input.Reason);
        return new(Legacy: false, Observed: verified, CustodianConfigured: reconciled is not null);
    }

    // Both the authenticated HTTP transition and the confirmed local application
    // use this preflight and the same Windows service transaction.
    private static async Task<Transition> PrepareTransitionPlan(TransitionRequest input, ConfigurationStore store,
        string root, string who, string session, CancellationToken stop, bool localAuthorityMigration = false,
        bool ordinaryLocalRights = false, bool liveLocalWithdrawal = false)
    {
        if (liveLocalWithdrawal && !ordinaryLocalRights ||
            ordinaryLocalRights && (localAuthorityMigration || input.EnableDirectoryAuthentication || input.PreparedRebindId is not null))
            throw new Refusal("local_rights_preflight_unsupported");
        if(!store.Read().Organizations.Any(o=>o.Id==input.OrganizationId)||string.IsNullOrWhiteSpace(input.Reason)||input.Reason.Length>1024||input.Reason.Any(char.IsControl))throw new InvalidDataException();
        var owner=Owner(root);var payload=VerifyPayload();if(!Equal(owner.Command,Command(payload.Host,HostConfig(root))))throw new Refusal("service_identity_changed");
        byte[] oldEngine=Read(EngineConfig(root),65536,true),oldHost=Read(HostConfig(root),16384,true),oldMarker=Read(Marker(root),8192,true);
        var policy=await CommercialPolicyAuthoringApi.ResolveEnginePolicy(Path.Combine(root,"policy-authority"),input.OrganizationId,input.AuthorityId,RunPolicyAuthority,stop);
        byte[] nextDocument = Read(policy["document"], CommercialPolicyDocumentLimit, false);
        string policySha256=Hash(nextDocument).ToLowerInvariant();
        if(input.ExpectedPolicySha256 is not null && input.ExpectedPolicySha256 != policySha256)
            throw new Refusal("reviewed_policy_document_changed");
        if(input.PreparedRebindId is not null&&!input.EnableDirectoryAuthentication)throw new Refusal("prepared_rebind_requires_directory_authentication");
        byte[] next=input.PreparedRebindId is { } rebind
            ?ReadPreparedRebind(root,rebind,who,oldEngine,input.OrganizationId,policy)
            :localAuthorityMigration ? CommercialPolicyAuthoringApi.BuildLocalAuthorityMigrationCandidate(oldEngine,input.OrganizationId,policy)
            :CommercialPolicyAuthoringApi.BuildPolicyTransitionCandidate(oldEngine,input.OrganizationId,policy);
        using var history=JsonDocument.Parse(Read(policy["history"],16*1024*1024,false));
        var entries=history.RootElement;byte[] statement=entries[entries.GetArrayLength()-1].GetProperty("document").EnumerateArray().Select(x=>x.GetByte()).ToArray();
        using var decoded=JsonDocument.Parse(statement);ulong revision=decoded.RootElement.GetProperty("revision").GetUInt64();
        string id=Guid.NewGuid().ToString("N"),directory=Path.Combine(Dir(root),"transition-"+id);StorageSecurity.EnsurePrivateDirectory(directory,machineOwned:true);
        DirectoryTransition? directoryAuth=null;
        PipeRepin? brokerPipe=null;
        if(input.EnableDirectoryAuthentication){
            if(input.PreparedRebindId is null)next=DirectoryCandidate(next,root,id);
            directoryAuth=PrepareDirectoryTransition(root,input.OrganizationId,directory,next,payload);
        }else{
            next=RepinExistingBroker(next,payload);
            brokerPipe=PrepareBrokerPipeRepin(root,oldEngine,oldHost,owner,payload);
        }
        bool liveSubjectNetworks = IsLiveSubjectNetworkPlan(oldEngine, nextDocument);
        if (liveSubjectNetworks && (ordinaryLocalRights || localAuthorityMigration || directoryAuth is not null ||
            input.PreparedRebindId is not null || brokerPipe is not null || !SupportsLiveLocalTransitionPreflight(next)))
            throw new Refusal("subject_network_live_transition_unavailable");
        string candidate=Path.Combine(directory,"engine.candidate.json");Write(candidate,next);
        bool liveLocalPreflight = false;
        if (ordinaryLocalRights)
        {
            if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
            using var service = new ServiceController(ServiceName);
            if (service.Status == ServiceControllerStatus.Running)
                await CheckEngineConfiguration(payload, candidate, "--check-local-rights-preflight");
            else
                await CheckTransitionCandidate(payload,candidate,root,directoryAuth);
        }
        else if (!localAuthorityMigration && directoryAuth is null && input.PreparedRebindId is null && SupportsLiveLocalTransitionPreflight(next))
        {
            if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
            using var service = new ServiceController(ServiceName); service.Refresh();
            if (service.Status == ServiceControllerStatus.Running)
            {
                _ = EngineSource(candidate, root);
                await CheckEngineConfiguration(payload, candidate, "--check-local-rights-preflight");
                liveLocalPreflight = true;
            }
            else await CheckTransitionCandidate(payload,candidate,root,directoryAuth);
        }
        else await CheckTransitionCandidate(payload,candidate,root,directoryAuth);
        CheckPolicyLifetime(next);
        var host=RepinHost(oldHost,payload);host["engineConfigSha256"]=Hash(next);byte[] nextHost=JsonSerializer.SerializeToUtf8Bytes(host);
        byte[] nextMarker=JsonSerializer.SerializeToUtf8Bytes(owner with{
            OperationId=id,EngineConfigSha256=Hash(next),HostConfigSha256=Hash(nextHost),
            TokenSha256=directoryAuth?.TokenSha256??owner.TokenSha256,
            PipeConfigSha256=directoryAuth is not null?Hash(directoryAuth.PipeConfig):brokerPipe is not null?Hash(brokerPipe.Next):owner.PipeConfigSha256
        });
        string digest=Hash(Encoding.UTF8.GetBytes("KERMARIA-ENGINE-POLICY-TRANSITION-V3\0"+session+"\0"+Hash(oldEngine)+Hash(oldHost)+Hash(oldMarker)+Hash(next)+Hash(nextHost)+Hash(nextMarker)+policySha256+(input.StartWhenStopped?"1":"0")+input.Reason));
        Write(Path.Combine(directory,"review.json"),JsonSerializer.SerializeToUtf8Bytes(new{actor=who,reason=input.Reason,at=DateTimeOffset.UtcNow,revision,policySha256,oldConfigSha256=Hash(oldEngine),newConfigSha256=Hash(next),confirmationSha256=digest,serviceInterruptionRequired=!liveSubjectNetworks}));
        return new(who,session,DateTimeOffset.UtcNow.AddMinutes(2),root,directory,digest,oldEngine,oldHost,oldMarker,next,nextHost,nextMarker,revision,policySha256,input.OrganizationId,input.AuthorityId,input.Reason,directoryAuth,input.PreparedRebindId,input.StartWhenStopped,payload,brokerPipe,localAuthorityMigration,ordinaryLocalRights,liveLocalPreflight,liveLocalWithdrawal,liveSubjectNetworks);
    }

    private static async Task<IResult> ApplyTransitionPlan(Transition plan, string id, CancellationToken stop, bool confirmedLocalRights = false)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        string root = plan.Root, who = plan.Actor;
        bool activeChanged=false,startAttempted=false,wasRunning=false,stopRequested=false,intentWritten=false,liveActivationPublished=false;
        FileStream? rightsJournalLease = null;
        PackageJournalLease? adminJournalLease = null;
        try
        {
            if (plan.OrdinaryLocalRights && (!confirmedLocalRights || plan.DirectoryAuth is not null ||
                plan.PreparedRebindId is not null || plan.LocalAuthorityMigration))
                throw new Refusal("local_rights_preflight_unsupported");
            if(VerifyPayload()!=plan.Package)throw new Refusal("reviewed_package_changed");
            if(Hash(Read(EngineConfig(root),65536,true))!=Hash(plan.OldEngine)||Hash(Read(HostConfig(root),16384,true))!=Hash(plan.OldHost)||Hash(Read(Marker(root),8192,true))!=Hash(plan.OldMarker))throw new Refusal("live_configuration_changed");
            Write(Path.Combine(plan.Directory,"engine.previous.json"),plan.OldEngine);Write(Path.Combine(plan.Directory,"host.previous.json"),plan.OldHost);Write(Path.Combine(plan.Directory,"ownership.previous.json"),plan.OldMarker);
            if(plan.BrokerPipe is { } reviewedPipe)
                Write(Path.Combine(plan.Directory,"broker-pipe.previous.json"),reviewedPipe.Previous);
            var latest=await CommercialPolicyAuthoringApi.ResolveEnginePolicy(Path.Combine(root,"policy-authority"),plan.OrganizationId,plan.AuthorityId,RunPolicyAuthority,stop);
            byte[] nextDocument = Read(latest["document"], CommercialPolicyDocumentLimit, false);
            if(!Equal(Hash(nextDocument),plan.PolicySha256))
                throw new Refusal("reviewed_policy_document_changed");
            if (plan.LiveSubjectNetworks && !IsLiveSubjectNetworkPlan(plan.OldEngine, nextDocument))
                throw new Refusal("subject_network_live_transition_changed");
            byte[] rebuilt=plan.PreparedRebindId is { } rebind
                ?ReadPreparedRebind(root,rebind,who,plan.OldEngine,plan.OrganizationId,latest)
                :plan.LocalAuthorityMigration ? CommercialPolicyAuthoringApi.BuildLocalAuthorityMigrationCandidate(plan.OldEngine,plan.OrganizationId,latest)
                :CommercialPolicyAuthoringApi.BuildPolicyTransitionCandidate(plan.OldEngine,plan.OrganizationId,latest);
            if(plan.DirectoryAuth is { } auth){
                RequireUnusedBrokerFiles(root);
                if(RequireDirectoryConfiguration(root,plan.OrganizationId).Revision!=auth.ConfigurationRevision)throw new Refusal("directory_configuration_changed");
                if(plan.PreparedRebindId is null)rebuilt=DirectoryCandidate(rebuilt,root,id);
            }else rebuilt=RepinExistingBroker(rebuilt,plan.Package);
            if(Hash(rebuilt)!=Hash(plan.NewEngine))throw new Refusal("reviewed_publication_changed");
            // Revalidate signed policy and all material immediately before disruption.
            string candidate=Path.Combine(plan.Directory,"engine.candidate.json");
            if(Hash(Read(candidate,65536,true))!=Hash(plan.NewEngine))throw new Refusal("candidate_configuration_changed");
            if(VerifyPayload()!=plan.Package)throw new Refusal("reviewed_package_changed");
            if (plan.LocalAuthorityMigration)
                await CheckEngineConfiguration(plan.Package, EngineConfig(root), "--check-authority-migration-source");
            using (var preflightService = new ServiceController(ServiceName))
            {
                if ((plan.OrdinaryLocalRights || plan.LiveLocalPreflight) && preflightService.Status == ServiceControllerStatus.Running)
                    await CheckEngineConfiguration(plan.Package, candidate, "--check-local-rights-preflight");
                else
                    await CheckTransitionCandidate(plan.Package,candidate,root,plan.DirectoryAuth);
            }
            CheckPolicyLifetime(plan.NewEngine);
            stop.ThrowIfCancellationRequested();
            Audit(root,id,"transition-prepared",who,plan.Reason);
            using var service=new ServiceController(ServiceName);service.Refresh();if(service.Status is not(ServiceControllerStatus.Running or ServiceControllerStatus.Stopped))throw new Refusal("service_transition_in_progress");
            wasRunning=service.Status==ServiceControllerStatus.Running;
            // Keep the installed configuration transaction and checkpoints. The
            // live engine commits its own protected journals for this narrow delta.
            bool liveWithdrawal = wasRunning && plan.LiveLocalWithdrawal;
            bool liveSubjectNetworks = wasRunning && plan.LiveSubjectNetworks;
            bool liveActivation = liveWithdrawal || liveSubjectNetworks;
            if (liveActivation)
            {
                if (plan.BrokerPipe is not null || plan.DirectoryAuth is not null)
                    throw new Refusal(liveSubjectNetworks ? "subject_network_requires_unchanged_broker" : "local_withdrawal_requires_unchanged_broker");
                // The live engine retains exclusive ownership of both journals.
                // Its cutover checks and advances the same authenticated revision store.
                service.Refresh();
                if (service.Status != ServiceControllerStatus.Running || VerifyPayload() != plan.Package ||
                    !Equal(Hash(Read(candidate,65536,true)), Hash(plan.NewEngine)))
                    throw new Refusal("local_rights_preflight_changed");
            }
            Write(Path.Combine(plan.Directory,"pending.json"),JsonSerializer.SerializeToUtf8Bytes(new{schema="kermaria-policy-transition-intent-v1",reviewId=id,actor=who,wasRunning,startWhenStopped=plan.StartWhenStopped,at=DateTimeOffset.UtcNow,oldEngineSha256=Hash(plan.OldEngine),newEngineSha256=Hash(plan.NewEngine),oldHostSha256=Hash(plan.OldHost),newHostSha256=Hash(plan.NewHost),oldMarkerSha256=Hash(plan.OldMarker),newMarkerSha256=Hash(plan.NewMarker),oldPipeSha256=plan.BrokerPipe is null?null:Hash(plan.BrokerPipe.Previous),newPipeSha256=plan.BrokerPipe is null?null:Hash(plan.BrokerPipe.Next),confirmedLocalRights,liveLocalWithdrawal=liveWithdrawal,liveSubjectNetworks,policyRevision=plan.Revision,policySha256=plan.PolicySha256,replayJournalsMustNotBeRestored=true}));
            intentWritten=true;
            if(wasRunning&&!liveActivation){service.Stop();stopRequested=true;await Wait(service,ServiceControllerStatus.Stopped);}
            if (!liveActivation && (plan.OrdinaryLocalRights || plan.LiveLocalPreflight))
            {
                using var oldConfig = JsonDocument.Parse(plan.OldEngine);
                using var nextConfig = JsonDocument.Parse(plan.NewEngine);
                string journal = oldConfig.RootElement.GetProperty("policy_state").GetString() ?? "";
                if (!Local(journal) || !Equal(journal, nextConfig.RootElement.GetProperty("policy_state").GetString() ?? ""))
                    throw new Refusal("local_rights_preflight_unsupported");
                StorageSecurity.Verify(journal, true);
                rightsJournalLease = new FileStream(journal, FileMode.Open, FileAccess.Read, FileShare.Read);
                StorageSecurity.Verify(journal, true);
                if (rightsJournalLease.Length is < 1 or > 16 * 1024 * 1024)
                    throw new Refusal("local_rights_journal_invalid");
                string journalHash = Convert.ToHexString(SHA256.HashData(rightsJournalLease));
                await CheckTransitionCandidate(plan.Package, candidate, root, null);
                await CheckEngineConfiguration(plan.Package, candidate, "--check-local-rights-journal");
                adminJournalLease = await VerifyRefreshJournal(plan.Package, candidate, plan.OldEngine, plan.NewEngine);
                var confirmedPolicy = await CommercialPolicyAuthoringApi.ResolveEnginePolicy(
                    Path.Combine(root, "policy-authority"), plan.OrganizationId, plan.AuthorityId, RunPolicyAuthority, stop);
                byte[] confirmedCandidate = RepinExistingBroker(
                    CommercialPolicyAuthoringApi.BuildPolicyTransitionCandidate(plan.OldEngine, plan.OrganizationId, confirmedPolicy),
                    plan.Package);
                rightsJournalLease.Position = 0;
                service.Refresh();
                if (service.Status != ServiceControllerStatus.Stopped || VerifyPayload() != plan.Package ||
                    !Equal(Hash(Read(confirmedPolicy["document"], CommercialPolicyDocumentLimit, false)), plan.PolicySha256) ||
                    !Equal(Hash(confirmedCandidate), Hash(plan.NewEngine)) ||
                    !Equal(journalHash, Convert.ToHexString(SHA256.HashData(rightsJournalLease))) ||
                    !Equal(Hash(Read(candidate,65536,true)), Hash(plan.NewEngine)) ||
                    !Equal(Hash(Read(EngineConfig(root),65536,true)), Hash(plan.OldEngine)) ||
                    !Equal(Hash(Read(HostConfig(root),16384,true)), Hash(plan.OldHost)) ||
                    !Equal(Hash(Read(Marker(root),8192,true)), Hash(plan.OldMarker)))
                    throw new Refusal("local_rights_preflight_changed");
            }
            if(plan.DirectoryAuth is { } broker){
                RequireUnusedBrokerFiles(root);
                if(RequireDirectoryConfiguration(root,plan.OrganizationId).Revision!=broker.ConfigurationRevision)throw new Refusal("directory_configuration_changed");
                byte[] token=ReadTransitionToken(broker);
                try{Write(Token(root),token);activeChanged=true;}
                finally{CryptographicOperations.ZeroMemory(token);}
                Write(PipeConfig(root),broker.PipeConfig);
                RemoveExactIfPresent(broker.TokenCandidate,broker.TokenSha256);
            }
            ReplaceExact(EngineConfig(root),plan.OldEngine,plan.NewEngine);activeChanged=true;
            if(plan.BrokerPipe is { } pipe)ReplaceExact(PipeConfig(root),pipe.Previous,pipe.Next);
            ReplaceExact(HostConfig(root),plan.OldHost,plan.NewHost);
            ReplaceExact(Marker(root),plan.OldMarker,plan.NewMarker);
            liveActivationPublished=liveActivation;
            _=Owner(root);
            adminJournalLease?.Dispose(); adminJournalLease = null;
            rightsJournalLease?.Dispose(); rightsJournalLease = null;
            bool verified=false;
            bool start=wasRunning||plan.StartWhenStopped;
            if(start){
                if (!liveActivation)
                {
                    Write(Path.Combine(plan.Directory,"start-attempted.json"),JsonSerializer.SerializeToUtf8Bytes(new{at=DateTimeOffset.UtcNow}));
                    startAttempted=true;service.Start();await Wait(service,ServiceControllerStatus.Running);
                }
                using var config=JsonDocument.Parse(plan.NewEngine);var admin=config.RootElement.GetProperty("administration");
                verified=await CommercialSessionsApi.ProbeAndSaveConnection(root,plan.OrganizationId,admin.GetProperty("port").GetInt32(),admin.GetProperty("control_token_file").GetString()!,who,plan.Reason,CancellationToken.None,plan.Revision,plan.PolicySha256);
            }
            if(wasRunning&&plan.PreparedRebindId is not null&&!verified)
                throw new Refusal("rebound_engine_not_verified");
            if(plan.StartWhenStopped&&!verified)
                throw new Refusal("applied_policy_not_observed");
            Audit(root,id,verified?"transition-engine-verified":"transition-configuration-written",who,plan.Reason);
            Write(Path.Combine(plan.Directory,"resolved.json"),JsonSerializer.SerializeToUtf8Bytes(new{phase=verified?"engine-verified":"configuration-written",at=DateTimeOffset.UtcNow,policyRevision=plan.Revision,policySha256=plan.PolicySha256,engineVerified=verified}));
            return Results.Json(new { ok = true, configurationWritten = true, applied = verified,
                applicationState = verified ? "applied" : "pending",
                policyRevision = plan.Revision, policySha256 = plan.PolicySha256,
                serviceState = start ? "Running" : "Stopped", engineVerified = verified,
                vpnTrafficQualified = false, replayJournalsRestored = false });
        }catch(Exception e)when(Known(e)){
            bool restored=false,manualReview=false;
            if((activeChanged||stopRequested)&&!startAttempted&&!liveActivationPublished){
                try{
                    foreach(var file in new[]{(Path:Marker(root),Old:plan.OldMarker,New:plan.NewMarker),(Path:HostConfig(root),Old:plan.OldHost,New:plan.NewHost),(Path:EngineConfig(root),Old:plan.OldEngine,New:plan.NewEngine)}){
                        string current=Hash(Read(file.Path,65536,true));if(current==Hash(file.New))ReplaceExact(file.Path,file.New,file.Old);else if(current!=Hash(file.Old))throw new InvalidOperationException("Concurrent modification during rollback");
                    }
                    if(plan.BrokerPipe is { } pipe){
                        string current=Hash(Read(PipeConfig(root),8192,true));
                        if(current==Hash(pipe.Next))ReplaceExact(PipeConfig(root),pipe.Next,pipe.Previous);
                        else if(current!=Hash(pipe.Previous))throw new InvalidOperationException("Broker pipe changed during rollback");
                    }
                    if(plan.DirectoryAuth is { } broker&&activeChanged){
                        RemoveExactIfPresent(PipeConfig(root),Hash(broker.PipeConfig));
                        RemoveExactIfPresent(Token(root),broker.TokenSha256);
                    }
                    restored=true;
                    if(wasRunning&&!confirmedLocalRights){await Check(VerifyPayload(),EngineConfig(root),plan.LocalAuthorityMigration);using var previous=new ServiceController(ServiceName);previous.Refresh();if(previous.Status==ServiceControllerStatus.StopPending)await Wait(previous,ServiceControllerStatus.Stopped);previous.Refresh();if(previous.Status==ServiceControllerStatus.Stopped){previous.Start();await Wait(previous,ServiceControllerStatus.Running);}else if(previous.Status!=ServiceControllerStatus.Running)throw new Refusal("previous_service_state_unverifiable");}
                }catch(Exception failure)when(Known(failure)){manualReview=true;}
            }
            // Once a new engine was started its authenticated replay state may
            // have advanced. Never restore old journals or old policy pointers.
            if(startAttempted||liveActivationPublished||intentWritten&&!restored)manualReview=true;
            bool outcomeAuditWritten=false;
            if((activeChanged||stopRequested||intentWritten)){
                try{Audit(root,Path.GetFileName(plan.Directory)["transition-".Length..],manualReview?"transition-manual-review":restored?"transition-restored":"transition-failed",plan.Actor,plan.Reason);outcomeAuditWritten=true;if(restored&&!manualReview)Write(Path.Combine(plan.Directory,"resolved.json"),JsonSerializer.SerializeToUtf8Bytes(new{phase="restored-before-start",at=DateTimeOffset.UtcNow}));}
                catch(Exception failure)when(Known(failure)){manualReview=true;}
            }
            return Results.Conflict(new{ok=false,applied=false,applicationState="error",configurationRestored=restored,manualReviewRequired=manualReview,outcomeAuditWritten,replayJournalsRestored=false,reason=e is Refusal?e.Message:"policy_transition_failed"});
        }
        finally { adminJournalLease?.Dispose(); rightsJournalLease?.Dispose(); }
    }

    public static void MapPolicyTransitions(WebApplication app,ConfigurationStore store,string root,Func<string> actor)
    {
        app.MapPost("/api/v1/engine-setup/policy/stage", (Delegate)((HttpContext context) => StageIndexedPolicy(context, store, root, actor)));
        app.MapGet("/api/v1/engine-setup/policy/recovery",()=>{
            try{
                var change=LoadIndexedPolicyChange(root);
                var accepted=LoadRightsApplication(root);
                object? indexedPolicyChange=change is { Completed:false } ? new{
                    change.OrganizationId,change.AuthorityId,
                    policyRevision=change.Target.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    sessionsQuiesced=change.Quiesced
                }:accepted is { Pending:true } ? new{
                    accepted.OrganizationId,accepted.AuthorityId,
                    policyRevision=accepted.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    sessionsQuiesced=false
                }:null;
                if(!Directory.Exists(Dir(root)))return Results.Ok(new{manualReviewRequired=false,operations=Array.Empty<object>(),indexedPolicyChange});
                StorageSecurity.Verify(Dir(root),false);
                var pending=Directory.EnumerateDirectories(Dir(root),"transition-*").Where(d=>File.Exists(Path.Combine(d,"pending.json"))&&!File.Exists(Path.Combine(d,"resolved.json"))).Take(129).ToArray();
                if(pending.Length>128)throw new InvalidDataException();
                var operations=pending.Select(d=>{StorageSecurity.Verify(d,false);using var record=JsonDocument.Parse(Read(Path.Combine(d,"pending.json"),8192,true));return new{operationId=Path.GetFileName(d),startMayHaveBeenAttempted=File.Exists(Path.Combine(d,"start-attempted.json")),manualReviewRequired=true,replayJournalsMustNotBeRestored=true};}).ToArray();
                return Results.Ok(new{manualReviewRequired=operations.Length>0,operations,indexedPolicyChange});
            }catch(Exception e)when(Known(e)){return Results.Json(new{manualReviewRequired=true,reason="recovery_state_unavailable"},statusCode:409);}
        });
        app.MapPost("/api/v1/engine-setup/policy/prepare",async(HttpContext context)=>{
            if(!await Gate.WaitAsync(0))return Results.Conflict(new{ok=false,reason="operation_in_progress"});
            try{
                if(!OperatingSystem.IsWindows())throw new InvalidDataException("Windows required");
                EnsureNoPendingPolicyTransition(root);
                var input=await TransitionBody<TransitionRequest>(context);string who=actor(),session=SessionBinding(context,who);
                foreach(var entry in Transitions.Where(x=>x.Value.Expires<DateTimeOffset.UtcNow))Transitions.TryRemove(entry.Key,out _);
                if(Transitions.Count>=128)return Results.StatusCode(429);
                var plan = await PrepareTransitionPlan(input, store, root, who, session, context.RequestAborted);
                string id = Path.GetFileName(plan.Directory)["transition-".Length..];
                Transitions[id] = plan;
                using var reviewed=JsonDocument.Parse(plan.NewEngine);
                var cfg=reviewed.RootElement;
                var rebindEndpoint=input.PreparedRebindId is null?null:new
                {
                    address=cfg.GetProperty("bind_ip").GetString(),
                    port=cfg.GetProperty("port").GetInt32(),
                    allowedPeers=cfg.GetProperty("allowed_peers").EnumerateArray().Select(peer=>peer.GetString()).ToArray(),
                    serverCertificateSha256=cfg.GetProperty("server_certificate_sha256").GetString()
                };
                return Results.Json(new{ok=true,reviewId=id,confirmationSha256=plan.Digest,policyRevision=plan.Revision,policySha256=plan.PolicySha256,oldConfigSha256=Hash(plan.OldEngine),newConfigSha256=Hash(plan.NewEngine),directoryMigration=plan.DirectoryAuth is not null,organizationRebind=input.PreparedRebindId is not null,rebindEndpoint,startWhenStopped=input.StartWhenStopped,serviceInterruptionRequired=!plan.LiveSubjectNetworks,applied=false,automaticRollbackAfterStart=false});
            }catch(Exception e)when(Known(e)){return Results.Conflict(new{ok=false,reason=e is Refusal?e.Message:"policy_transition_preflight_failed"});}
            finally{Gate.Release();}
        });
        app.MapPost("/api/v1/engine-setup/policy/confirm",async(HttpContext context)=>{
            if(!await Gate.WaitAsync(0))return Results.Conflict(new{ok=false,reason="operation_in_progress"});
            try{
                if(!OperatingSystem.IsWindows())throw new InvalidDataException();
                var input=await TransitionBody<TransitionConfirmation>(context);string who=actor(),session=SessionBinding(context,who);
                if(!Transitions.TryRemove(input.ReviewId,out var plan)||plan.Actor!=who||plan.Session!=session||plan.Expires<=DateTimeOffset.UtcNow||plan.Digest!=input.ConfirmationSha256||plan.Root!=root||
                    !input.AcceptInterruption&&!plan.LiveSubjectNetworks)throw new InvalidOperationException("Review expired or changed");
                EnsureNoPendingPolicyTransition(root);_=Owner(root);
                return await ApplyTransitionPlan(plan, input.ReviewId, context.RequestAborted);
            }catch(Exception e)when(Known(e)){
                return Results.Conflict(new{ok=false,applied=false,applicationState="error",configurationRestored=false,
                    manualReviewRequired=false,outcomeAuditWritten=false,replayJournalsRestored=false,
                    reason=e is Refusal?e.Message:"policy_transition_failed"});
            }finally{Gate.Release();}
        });
    }
}
