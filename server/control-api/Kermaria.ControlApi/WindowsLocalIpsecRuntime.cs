using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Kermaria.Configuration;

[assembly: InternalsVisibleTo("CommercialPolicyAuthoring.Tests")]

internal sealed class WindowsLocalIpsecRuntime(string root, Func<byte[], CancellationToken, Task<byte[]>> authority, bool packaged = false)
{
    internal sealed class Refusal(string code) : IOException(code) { public string Code { get; } = code; }
    private sealed record Registration(string OrganizationId, string AuthorityId, string OwnerNode, string SwanctlSha256,
        bool InitiateOnNatPort, string? EnrollmentKey = null, bool StandaloneConsole = false);
    private sealed record Enrollment(string OrganizationId, string OwnerNode, string TunnelId, string ConfigurationSha256, string Signature);
    internal sealed record SiteJournal(string TunnelId, string ConfigurationSha256, string SecretId, string Generation, string Phase, Guid? WfpProvider = null);
    internal sealed record Intent(string TunnelId, string ConfigurationSha256, string ConfigurationJson, string? Secret, bool Enabled,
        string? OrganizationId = null);
    // Review-only format: no migration is applied and no VPN object is started.
    internal sealed record MultiIntentState(int SchemaVersion, Intent[] Tunnels);
    internal sealed record Profile(string Name, string Child, string Connections, string LocalId, string RemoteId,
        string LocalSelector, string RemoteSelector, string InterfaceName, IPAddress ServiceAddress, bool RequiresForwarding,
        string RemoteEndpoint = "", string IkeVersion = "ikev1", uint RequestId = 0,
        ushort LocalIkePort = 500, ushort LocalNatTPort = 4500);
    private sealed record Command(int Code, string Output);
    private readonly SemaphoreSlim gate = new(1, 1);
    private volatile bool shuttingDown;
    private string? loadedHash;
    private DateTimeOffset retryAfter;
    private readonly WindowsPackagedSiteDaemon? daemon = packaged ? new WindowsPackagedSiteDaemon(root) : null;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };
    private string Folder => packaged ? Path.Combine(root, "site-to-site-packaged") : Path.Combine(root, "ipsec-local");
    private string RegistrationPath => Path.Combine(root, "site-to-site-windows.json");
    private string IntentPath => Path.Combine(Folder, "intent.json");
    private string JournalPath => Path.Combine(Folder, "vici-journal.json");
    private string TransitPath => Path.Combine(Folder, "site-transit.json");
    internal sealed record SiteTransit(WindowsSiteTransitGuard.Intent Deny, Guid? NativeProvider = null,
        WindowsSiteRoute.Intent? Route = null, WindowsSiteRoute.Receipt? RouteProof = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        WindowsSiteTransitGuard.Intent? Replacement = null)
    {
        internal bool MatchesScope(string organization, string tunnel, string hash, string local, string remote) =>
            Deny.OrganizationId == organization && Deny.TunnelId == tunnel && Deny.ConfigurationSha256 == hash &&
            Deny.LocalSelector == local && Deny.RemoteSelector == remote;

        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        internal WindowsSiteRoute.IntentionWithReceipt RequireActiveRoute(SiteJournal? journal, string generation)
        {
            if (Replacement is not null || NativeProvider is not Guid provider || provider == Guid.Empty ||
                journal is not { Phase: "active" } || journal.TunnelId != Deny.TunnelId ||
                journal.ConfigurationSha256 != Deny.ConfigurationSha256 || journal.Generation != generation ||
                journal.WfpProvider != provider)
                throw new IOException("Site tunnel SA has no verified generation receipt.");
            if (Route is not { } route || RouteProof is not { } proof ||
                route.Generation != provider || route.Selector != Deny.RemoteSelector)
                throw new IOException("Site route generation receipt is missing.");
            return new(route, proof);
        }

        internal SiteTransit StageReplacement(WindowsSiteTransitGuard.Intent next)
        {
            if (Replacement is not null) throw new InvalidDataException("A site transit guard replacement is already pending.");
            RequireRetired();
            WindowsSiteTransitGuard.ValidateReplacement(Deny, next);
            return this with { Replacement = next };
        }

        internal SiteTransit FinishReplacement(Action<WindowsSiteTransitGuard.Intent, WindowsSiteTransitGuard.Intent> replace)
        {
            if (Replacement is not { } next) throw new InvalidDataException("No site transit guard replacement is pending.");
            RequireRetired();
            WindowsSiteTransitGuard.ValidateReplacement(Deny, next);
            replace(Deny, next);
            return new(next);
        }

        private void RequireRetired()
        {
            if (NativeProvider is not null || Route is not null || RouteProof is not null)
                throw new IOException("Site transit guard replacement requires a retired provider and route.");
        }
    }
    private SiteTransit? transit;
    private IDisposable? negotiationBlock;
    internal bool Registered => OperatingSystem.IsWindows() && File.Exists(RegistrationPath);
    internal bool OwnedByConsole(bool standalone) => packaged ? !standalone : Registered && ReadRegistration().StandaloneConsole == standalone;
    internal bool Handles(string organization) => packaged ? EngineProvisionApi.InstalledCatalogAuthority(root, organization) is not null :
        Registered && ReadRegistration().OrganizationId == organization;
    internal void ShutdownPackaged()
    {
        shuttingDown = true;
        gate.Wait();
        try { StopPackaged(); }
        finally { gate.Release(); }
    }

    private void StopPackaged()
    {
        if (OperatingSystem.IsWindows() && daemon?.Running == true && transit is { } lifecycle)
            negotiationBlock ??= WindowsSiteTransitGuard.BlockDuringNegotiation(lifecycle.Deny);
        daemon?.Stop();
        if (OperatingSystem.IsWindows() && Read<SiteTransit>(TransitPath, 8192) is { } previous)
            RetireTransit(previous);
        Interlocked.Exchange(ref negotiationBlock, null)?.Dispose();
        loadedHash = null;
    }

    internal async Task<object> StatusAsync(string organization, CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            var settings = For(organization);
            var intent = Read<Intent>(IntentPath, 65536);
            if (packaged && intent is not null && intent.OrganizationId != organization) intent = null;
            if (packaged && daemon?.Running != true)
                return new { available = true, ownerNode = settings.OwnerNode, engineState = "stopped", tunnels = intent is null ? Array.Empty<object>() :
                    new object[] { new { tunnelId = intent.TunnelId, configurationSha256 = intent.ConfigurationSha256, state = intent.Enabled ? "unavailable" : "inactive" } } };
            var sas = await Checked(settings, stop, "--list-sas");
            if (packaged)
            {
                if (intent is null) return new { available = true, ownerNode = settings.OwnerNode, engineState = "running", tunnels = Array.Empty<object>() };
                var activeProfile = Parse(intent, settings.InitiateOnNatPort, allowIkev2: true);
                string packagedState = Observe(sas, activeProfile, intent.Enabled);
                if (packagedState == "established")
                {
                    if (negotiationBlock is not null) packagedState = "negotiating";
                    else
                    {
                        try
                        {
                            if (!OperatingSystem.IsWindows()) throw new IOException("Windows transit unavailable.");
                            VerifyPackagedTransit(intent);
                        }
                        catch (Exception error) when (Known(error)) { packagedState = "unavailable"; }
                    }
                }
                return new { available = true, ownerNode = settings.OwnerNode, engineState = "running", tunnels = new[] { new {
                    tunnelId = intent.TunnelId, configurationSha256 = intent.ConfigurationSha256, state = packagedState } } };
            }
            if (intent is null) return new { available = true, ownerNode = settings.OwnerNode, tunnels = Array.Empty<object>() };
            var profile = Parse(intent);
            string state = Observe(sas, profile, intent.Enabled);
            return new { available = true, ownerNode = settings.OwnerNode, tunnels = new[] { new {
                tunnelId = intent.TunnelId, configurationSha256 = intent.ConfigurationSha256, state } } };
        }
        finally { gate.Release(); }
    }

    internal async Task ChangeAsync(string organization, string tunnelId, string hash, string action,
        CommercialIpsecRuntime.Activation? input, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        await gate.WaitAsync(stop);
        bool intentChanged = false;
        try
        {
            if (shuttingDown) throw new IOException("Site IPsec runtime is stopping.");
            var settings = For(organization);
            var current = Read<Intent>(IntentPath, 65536);
            if (packaged && current is not null && current.OrganizationId != organization && (current.Enabled || action == "deactivate"))
                throw new Refusal("deactivate_old_revision_first");
            if (action == "deactivate")
            {
                if (current is null || current.TunnelId != tunnelId || current.ConfigurationSha256 != hash)
                    throw new Refusal("configuration_hash_mismatch");
                var disabled = current with { Enabled = false, Secret = null };
                Save(disabled);
                intentChanged = true;
                await Reconcile(settings, disabled, stop);
                return;
            }
            if (input?.Psk is null) throw new Refusal("windows_ipsec_profile_unsupported");
            if (current is { Enabled: true } && (current.TunnelId != tunnelId || current.ConfigurationSha256 != hash))
                throw new Refusal("deactivate_old_revision_first");
            var next = new Intent(tunnelId, hash, input.ConfigurationJson, null, true, packaged ? organization : null);
            var profile = Parse(next, settings.InitiateOnNatPort, allowIkev2: packaged);
            if (!await Authorized(settings, next, stop)) throw new Refusal("tunnel_not_authorized");
            RequireInterface(profile);
            if (packaged) await RequireRouteAsync(profile, stop);
            next = next with { Secret = CommercialSiteToSiteApi.Protect(input.Psk) };
            if (packaged) StorageSecurity.EnsurePrivateDirectory(Folder);
            Save(next);
            intentChanged = true;
            await Reconcile(settings, next, stop, authorized: true);
        }
        catch { if (packaged && intentChanged) StopPackaged(); throw; }
        finally { gate.Release(); }
    }

    internal async Task RestoreAsync(CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var interval = new PeriodicTimer(TimeSpan.FromSeconds(15));
        try
        {
            do
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                deadline.CancelAfter(TimeSpan.FromSeconds(13));
                var bounded = deadline.Token;
                await gate.WaitAsync(stop);
                try
                {
                    if (shuttingDown) return;
                    if (Read<Intent>(IntentPath, 65536) is { } intent)
                    {
                        var settings = packaged ? For(intent.OrganizationId ?? throw new InvalidDataException("Missing IPsec organization")) : ReadRegistration();
                        await Reconcile(settings, intent, bounded);
                    }
                    else if (packaged) StopPackaged();
                }
                catch (Exception error) when (Known(error)) { if (packaged) StopPackaged(); }
                finally { gate.Release(); }
            } while (await interval.WaitForNextTickAsync(stop));
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal async Task AdoptAsync(string organization, string tunnelId, string hash, string configuration, string secret,
        CancellationToken stop)
    {
        var settings = For(organization);
        var active = new Intent(tunnelId, hash, configuration, null, true);
        if (!Enrolled(settings, active)) throw new Refusal("tunnel_not_authorized");
        var profile = Parse(active, settings.InitiateOnNatPort, allowIkev2: packaged);
        RequireInterface(profile);
        if (Read<Intent>(IntentPath, 65536) is { } old &&
            (old.TunnelId != tunnelId || old.ConfigurationSha256 != hash || !old.Enabled))
            throw new Refusal("deactivate_old_revision_first");
        if (Observe(await Checked(settings, stop, "--list-sas"), profile, false) != "established")
            throw new Refusal("windows_ipsec_adoption_requires_live_tunnel");
        Save(active with { Secret = CommercialSiteToSiteApi.Protect(secret) });
    }

    private async Task Reconcile(Registration settings, Intent intent, CancellationToken stop, bool authorized = false)
    {
        try { await ReconcileCore(settings, intent, stop, authorized); }
        catch { if (packaged) StopPackaged(); throw; }
    }

    private async Task ReconcileCore(Registration settings, Intent intent, CancellationToken stop, bool authorized)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var profile = Parse(intent, settings.InitiateOnNatPort, allowIkev2: packaged);
        if (intent.Enabled && !authorized)
        {
            try { authorized = await Authorized(settings, intent, stop); }
            catch (Exception error) when (Known(error) && !stop.IsCancellationRequested) { authorized = false; }
        }
        if (!intent.Enabled || !authorized)
        {
            if (packaged)
            {
                if (daemon?.Running == true)
                {
                    var journal = Read<SiteJournal>(JournalPath, 4096);
                    if (journal is null || !ValidJournal(journal) || journal.Phase != "active" || journal.Generation != daemon.Generation ||
                        journal.TunnelId != intent.TunnelId || journal.ConfigurationSha256 != intent.ConfigurationSha256)
                        throw new IOException("Site IPsec recovery ownership unconfirmed.");
                    await WithdrawSiteJournal(journal, SaveJournal,
                        (entry, operation) => SiteHelper(settings, intent, entry, operation, null, stop), StopPackaged);
                }
                StopPackaged(); return;
            }
            if (loadedHash == "") return;
            await WithConfiguration(settings, "connections {}\nsecrets {}\n", stop);
            await Swan(settings, stop, "--terminate", "--ike", profile.Name, "--timeout", "4", "--force");
            if (Observe(await Checked(settings, stop, "--list-sas"), profile, false) != "inactive")
                throw new IOException("IPsec shutdown unconfirmed");
            loadedHash = "";
            return;
        }
        RequireInterface(profile);
        if (intent.Secret is null) throw new InvalidDataException("Pre-shared key missing");
        if (packaged)
        {
            var peer = await RequireRouteAsync(profile, stop);
            var lifecycle = RequireTransit(settings, intent, profile);
            if (daemon?.Running != true)
            {
                negotiationBlock ??= WindowsSiteTransitGuard.BlockDuringNegotiation(lifecycle.Deny);
                RetireTransit(lifecycle);
                var provider = Guid.NewGuid();
                var route = WindowsSiteRoute.Plan(profile.RemoteSelector, peer,
                    profile.InterfaceName, profile.ServiceAddress, provider);
                WindowsSiteRoute.RequireAbsent(route);
                transit = new(lifecycle.Deny, provider, route);
                SaveTransit(transit);
                transit = transit with { RouteProof = WindowsSiteRoute.Add(route) };
                SaveTransit(transit);
                await daemon!.StartAsync(profile.ServiceAddress, peer.ToString(), profile.LocalIkePort, profile.LocalNatTPort, stop,
                    ownedTunnelProvider: provider);
                if (!daemon.Running) throw new IOException("Local IPsec daemon not running");
                WindowsSiteTransitGuard.RequireProviderPresent(provider);
                loadedHash = null;
            }
            else
            {
                var current = VerifyPackagedTransit(intent);
                var expected = WindowsSiteRoute.Plan(profile.RemoteSelector, peer,
                    profile.InterfaceName, profile.ServiceAddress, current.Generation);
                if (!daemon!.OwnsPeer(peer) || expected != current)
                    throw new IOException("The site WAN peer or route changed during an active generation.");
            }
        }
        var connections = await Checked(settings, stop, "--list-conns", "--ike", profile.Name);
        if (loadedHash != intent.ConfigurationSha256 || !connections.Split('\n').Any(line => line.StartsWith(profile.Name + ":", StringComparison.Ordinal)))
        {
            byte[] key = Encoding.UTF8.GetBytes(CommercialSiteToSiteApi.Unprotect(intent.Secret));
            try
            {
                if (packaged)
                {
                    var previous = Read<SiteJournal>(JournalPath, 4096);
                    string generation = daemon!.Generation;
                    if (!MayStartSiteJournal(previous, generation))
                        throw new IOException("Site IPsec recovery state requires daemon shutdown.");
                    var journal = new SiteJournal(intent.TunnelId, intent.ConfigurationSha256, "kvp-s2s-" + Guid.NewGuid().ToString("N"),
                        generation, "prepared", WfpProvider: transit!.NativeProvider);
                    await StageSiteJournal(journal, SaveJournal,
                        (entry, operation) => SiteHelper(settings, intent, entry, operation, operation == "load_secret" ? key : null, stop),
                        StopPackaged);
                }
                else await WithConfiguration(settings, profile.Connections +
                    $"secrets {{\n  ike-local {{\n    id-1 = {profile.LocalId}\n    id-2 = {profile.RemoteId}\n    secret = 0x{Convert.ToHexStringLower(key)}\n  }}\n}}\n", stop);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
            loadedHash = intent.ConfigurationSha256;
            retryAfter = DateTimeOffset.MinValue;
        }
        if (retryAfter <= DateTimeOffset.UtcNow &&
            MayInitiateForObservation(Observe(await Checked(settings, stop, "--list-sas"), profile, false)))
        {
            if (packaged) negotiationBlock ??= WindowsSiteTransitGuard.BlockDuringNegotiation(transit!.Deny);
            retryAfter = DateTimeOffset.UtcNow.AddSeconds(30);
            var result = await Swan(settings, stop, InitiationArguments(profile));
            if (packaged && result.Code != 0) throw new IOException("Local IPsec initiation failed");
        }
        if (packaged && negotiationBlock is not null &&
            Observe(await Checked(settings, stop, "--list-sas"), profile, false) == "established")
        {
            VerifyPackagedTransit(intent);
            Interlocked.Exchange(ref negotiationBlock, null)?.Dispose();
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private WindowsSiteRoute.Intent VerifyPackagedTransit(Intent intent)
    {
        if (daemon?.Running != true || transit is not { } current || current.Deny.TunnelId != intent.TunnelId ||
            current.Deny.ConfigurationSha256 != intent.ConfigurationSha256)
            throw new IOException("Site tunnel transit scope changed.");
        var route = current.RequireActiveRoute(Read<SiteJournal>(JournalPath, 4096), daemon.Generation);
        WindowsSiteTransitGuard.Inspect(current.Deny);
        WindowsSiteTransitGuard.RequireProviderPresent(route.Intention.Generation);
        WindowsSiteRoute.Require(route);
        return route.Intention;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private SiteTransit RequireTransit(Registration settings, Intent intent, Profile profile)
    {
        StorageSecurity.EnsurePrivateDirectory(Folder, machineOwned: true);
        var stored = Read<SiteTransit>(TransitPath, 8192);
        WindowsSiteTransitGuard.Intent NewGuard() => new(settings.OrganizationId, intent.TunnelId, intent.ConfigurationSha256,
            profile.LocalSelector, profile.RemoteSelector, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        if (stored is null)
        {
            stored = new(NewGuard());
            SaveTransit(stored);
        }
        if (stored.Replacement is not null) stored = CompleteTransitReplacement(stored);
        if (!stored.MatchesScope(settings.OrganizationId, intent.TunnelId, intent.ConfigurationSha256,
            profile.LocalSelector, profile.RemoteSelector))
        {
            if (daemon?.Running == true) throw new IOException("A running site tunnel cannot change its transit guard.");
            var retired = RetireTransit(stored);
            Interlocked.Exchange(ref negotiationBlock, null)?.Dispose();
            var staged = retired.StageReplacement(NewGuard());
            SaveTransit(staged);
            stored = CompleteTransitReplacement(staged);
        }
        if (stored.NativeProvider == Guid.Empty) throw new IOException("Site tunnel provider identity missing.");
        WindowsSiteTransitGuard.Require(stored.Deny);
        transit = stored;
        return stored;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private SiteTransit CompleteTransitReplacement(SiteTransit staged)
    {
        if (daemon?.Running == true) throw new IOException("A running site tunnel cannot change its transit guard.");
        var completed = staged.FinishReplacement(WindowsSiteTransitGuard.ReplaceRetired);
        SaveTransit(completed);
        return completed;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private void SaveTransit(SiteTransit plan)
    {
        _ = WindowsSiteTransitGuard.Plan(plan.Deny);
        string temporary = Path.Combine(Folder, $"{Guid.NewGuid():N}.transit.tmp");
        try
        {
            using (var file = PrivateFile(temporary))
            {
                JsonSerializer.Serialize(file, plan, Json);
                file.Flush(true);
            }
            File.Move(temporary, TransitPath, true);
        }
        finally { File.Delete(temporary); }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private SiteTransit RetireTransit(SiteTransit previous)
    {
        if (previous.Replacement is not null) return CompleteTransitReplacement(previous);
        WindowsSiteTransitGuard.Require(previous.Deny);
        if (previous.NativeProvider is Guid provider) WindowsSiteTransitGuard.RequireProviderRetired(provider);
        if (previous.Route is null && previous.RouteProof is not null)
            throw new IOException("Site route ownership receipt is incomplete.");
        if (previous.Route is { } route)
        {
            if (route.Generation != previous.NativeProvider || route.Selector != previous.Deny.RemoteSelector)
                throw new IOException("Site route generation or selector changed; retirement refused.");
            if (previous.RouteProof is { } proof) WindowsSiteRoute.Remove(new(route, proof));
            else WindowsSiteRoute.RequireAbsent(route);
        }
        if (previous.NativeProvider is not null || previous.Route is not null)
        {
            var retired = new SiteTransit(previous.Deny);
            SaveTransit(retired);
            return retired;
        }
        return previous;
    }

    internal static string[] InitiationArguments(Profile profile) => ["--initiate", "--ike", profile.Name, "--child", profile.Child, "--timeout", "5"];

    internal static bool MayInitiateForObservation(string state) => state is "inactive" or "negotiating" or "partial";

    private Task<bool> Authorized(Registration settings, Intent intent, CancellationToken stop) =>
        !packaged && Enrolled(settings, intent) ? Task.FromResult(true) : CommercialPolicyAuthoringApi.AuthorizesLocalIpsec(Path.Combine(root, "policy-authority"),
            settings.OrganizationId, settings.AuthorityId, intent.TunnelId, intent.ConfigurationSha256, authority, stop);

    // A machine administrator may adopt one already deployed tunnel. Its separate
    // enrollment key grants only this precise revision. Other drafts need policy grants.
    private bool Enrolled(Registration settings, Intent intent)
    {
        if (settings.EnrollmentKey is null) return false;
        var enrollment = Read<Enrollment>(Path.Combine(Folder, "enrollment.json"), 4096);
        if (enrollment is null || enrollment.OrganizationId != settings.OrganizationId || enrollment.OwnerNode != settings.OwnerNode ||
            enrollment.TunnelId != intent.TunnelId || enrollment.ConfigurationSha256 != intent.ConfigurationSha256)
            return false;
        using var verifier = ECDsa.Create();
        byte[] publicKey = Convert.FromBase64String(settings.EnrollmentKey);
        verifier.ImportSubjectPublicKeyInfo(publicKey, out int consumed);
        if (consumed != publicKey.Length || verifier.KeySize != 256) throw new InvalidDataException("Invalid IPsec enrollment key");
        byte[] payload = Encoding.UTF8.GetBytes("KERMARIA-WINDOWS-IPSEC-ENROLLMENT-V1\n" +
            $"{enrollment.OrganizationId}\n{enrollment.OwnerNode}\n{enrollment.TunnelId}\n{enrollment.ConfigurationSha256}\n");
        return verifier.VerifyData(payload, Convert.FromBase64String(enrollment.Signature), HashAlgorithmName.SHA256);
    }

    private Registration ReadRegistration(bool requireLegacyFolder = true)
    {
        var entry = Read<Registration>(RegistrationPath, 4096) ?? throw new InvalidDataException("Local IPsec registration missing");
        if (!ProductConfiguration.Id(entry.OrganizationId) || !ProductConfiguration.Id(entry.AuthorityId) ||
            !ProductConfiguration.Id(entry.OwnerNode) || !Digest(entry.SwanctlSha256))
            throw new InvalidDataException("Invalid local IPsec registration");
        if (requireLegacyFolder) StorageSecurity.Verify(Path.Combine(root, "ipsec-local"), true);
        return entry;
    }

    private Registration For(string organization)
    {
        if (packaged)
        {
            string authorityId = EngineProvisionApi.InstalledCatalogAuthority(root, organization) ?? throw new Refusal("tunnel_not_authorized");
            bool nat = Registered && ReadRegistration(requireLegacyFolder: false) is { } prior && prior.OrganizationId == organization && prior.InitiateOnNatPort;
            return new(organization, authorityId, Environment.MachineName, "", nat);
        }
        var entry = ReadRegistration();
        if (entry.OrganizationId != organization) throw new InvalidDataException("Local IPsec organization mismatch");
        return entry;
    }

    private static T? Read<T>(string path, int limit) where T : class
    {
        if (!File.Exists(path)) return null;
        StorageSecurity.Verify(path, true);
        using var stream = File.OpenRead(path);
        if (stream.Length is < 1 || stream.Length > limit) throw new InvalidDataException("Invalid local IPsec state size");
        using var doc = JsonDocument.Parse(stream);
        ConfigurationStore.Unique(doc.RootElement);
        return doc.Deserialize<T>(Json) ?? throw new InvalidDataException("Missing local IPsec state");
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private void Save(Intent intent)
    {
        string temporary = Path.Combine(Folder, $"{Guid.NewGuid():N}.json");
        try
        {
            using (var file = PrivateFile(temporary))
            {
                JsonSerializer.Serialize(file, intent, Json);
                file.Flush(true);
            }
            File.Move(temporary, IntentPath, true);
        }
        finally { File.Delete(temporary); }
    }

    internal static bool ValidJournal(SiteJournal journal) => ProductConfiguration.Id(journal.TunnelId) && journal.TunnelId.Length <= 48 &&
        Digest(journal.ConfigurationSha256) && journal.SecretId is not null && journal.Generation is not null && Regex.IsMatch(journal.SecretId, @"\Akvp-s2s-[a-f0-9]{32}\z", RegexOptions.CultureInvariant) &&
        Regex.IsMatch(journal.Generation, @"\Aike-[a-f0-9]{10}\.sock\z", RegexOptions.CultureInvariant) &&
        journal.Phase is "prepared" or "secret_loading" or "secret_loaded" or "connection_loading" or "active" or "withdrawing" or "withdrawn";

    internal static MultiIntentState PreviewLegacyMigration(Intent? legacy, string? organizationId)
    {
        if (legacy is null) return new(2, []);
        if (!ProductConfiguration.Id(organizationId) || legacy.OrganizationId is not null && legacy.OrganizationId != organizationId)
            throw new InvalidDataException("Legacy site IPsec organization is missing or does not match.");
        if (legacy.ConfigurationJson is null || Encoding.UTF8.GetByteCount(legacy.ConfigurationJson) > 16384)
            throw new InvalidDataException("Invalid legacy IPsec configuration size.");
        // Validate the exact existing document and hash without authorizing or applying it.
        _ = Parse(legacy, allowIkev2: true);
        if (legacy.Enabled && legacy.Secret is null) throw new InvalidDataException("Enabled legacy site IPsec secret is missing.");
        if (legacy.Secret is not null)
        {
            if (legacy.Secret.Length > 21848) throw new InvalidDataException("Invalid protected legacy IPsec secret size.");
            byte[] protectedBytes;
            try { protectedBytes = Convert.FromBase64String(legacy.Secret); }
            catch (FormatException error) { throw new InvalidDataException("Invalid protected legacy IPsec secret.", error); }
            try { if (protectedBytes.Length is < 1 or > 16384) throw new InvalidDataException("Invalid protected legacy IPsec secret."); }
            finally { CryptographicOperations.ZeroMemory(protectedBytes); }
        }
        return new(2, [legacy with { OrganizationId = organizationId }]);
    }

    // A changed generation is accepted only for the process-owned packaged
    // daemon: its previous job is closed before a new instance is started.
    internal static bool MayStartSiteJournal(SiteJournal? previous, string generation) =>
        generation is not null && Regex.IsMatch(generation, @"\Aike-[a-f0-9]{10}\.sock\z", RegexOptions.CultureInvariant) &&
        (previous is null || ValidJournal(previous) && (previous.Generation != generation || previous.Phase == "withdrawn"));

    internal static async Task StageSiteJournal(SiteJournal journal, Action<SiteJournal> persist,
        Func<SiteJournal, string, Task> invoke, Action rollback)
    {
        if (!ValidJournal(journal) || journal.Phase != "prepared") throw new InvalidDataException("Invalid site IPsec staging journal.");
        try
        {
            persist(journal);
            journal = journal with { Phase = "secret_loading" }; persist(journal);
            await invoke(journal, "load_secret");
            journal = journal with { Phase = "secret_loaded" }; persist(journal);
            journal = journal with { Phase = "connection_loading" }; persist(journal);
            await invoke(journal, "load_connection");
            persist(journal with { Phase = "active" });
        }
        catch (Exception failure)
        {
            try { rollback(); }
            catch (Exception rollbackFailure) { throw new IOException("Site IPsec rollback unconfirmed.", new AggregateException(failure, rollbackFailure)); }
            throw;
        }
    }

    internal static async Task WithdrawSiteJournal(SiteJournal journal, Action<SiteJournal> persist,
        Func<SiteJournal, string, Task> invoke, Action stopDaemon)
    {
        if (!ValidJournal(journal) || journal.Phase != "active") throw new InvalidDataException("Invalid site IPsec withdrawal journal.");
        try
        {
            journal = journal with { Phase = "withdrawing" }; persist(journal);
            await invoke(journal, "withdraw_connection");
            await invoke(journal, "withdraw_secret");
            persist(journal with { Phase = "withdrawn" });
        }
        catch (Exception failure)
        {
            try { stopDaemon(); }
            catch (Exception stopFailure) { throw new IOException("Site IPsec shutdown unconfirmed.", new AggregateException(failure, stopFailure)); }
            throw;
        }
        stopDaemon();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private void SaveJournal(SiteJournal journal)
    {
        if (!ValidJournal(journal)) throw new InvalidDataException("Invalid site IPsec recovery journal.");
        string temporary = Path.Combine(Folder, $"{Guid.NewGuid():N}.journal.tmp");
        try
        {
            using (var file = PrivateFile(temporary)) { JsonSerializer.Serialize(file, journal, Json); file.Flush(true); }
            File.Move(temporary, JournalPath, true);
        }
        finally { File.Delete(temporary); }
    }

    private async Task SiteHelper(Registration settings, Intent intent, SiteJournal journal, string operation, byte[]? secret, CancellationToken stop)
    {
        if (!packaged || daemon is null || !ValidJournal(journal) || daemon.Generation != journal.Generation ||
            journal.WfpProvider is not null && journal.WfpProvider != transit?.NativeProvider ||
            journal.TunnelId != intent.TunnelId || journal.ConfigurationSha256 != intent.ConfigurationSha256)
            throw new InvalidDataException("Site IPsec recovery scope mismatch.");
        byte[] request = EncodeSiteHelperRequest(intent, journal, operation, settings.InitiateOnNatPort, secret);
        try
        {
            var result = await daemon.RunSiteHelperAsync(request, stop);
            if (result.ExitCode != 0 || result.StandardOutput.Trim() != "{\"ok\":true}")
                throw new IOException(result.ExitCode == 2 ? "Site IPsec operation refused before load." : "Site IPsec operation unconfirmed.");
        }
        finally { CryptographicOperations.ZeroMemory(request); }
    }

    internal static byte[] EncodeSiteHelperRequest(Intent intent, SiteJournal journal, string operation, bool nat, byte[]? secret)
    {
        if (!ValidJournal(journal) || journal.TunnelId != intent.TunnelId || journal.ConfigurationSha256 != intent.ConfigurationSha256 ||
            intent.ConfigurationJson is null || intent.ConfigurationSha256 != Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(intent.ConfigurationJson))) ||
            operation is not ("load_secret" or "load_connection" or "withdraw_connection" or "withdraw_secret") ||
            (operation == "load_secret" ? secret is not { Length: > 0 and <= 16384 } : secret is not null))
            throw new InvalidDataException("Invalid site IPsec helper request.");
        byte[] metadata = JsonSerializer.SerializeToUtf8Bytes(new { operation, configurationJson = intent.ConfigurationJson,
            secretId = journal.SecretId, initiateOnNatPort = nat });
        if (metadata.Length is < 1 or > 32768 || 4 + metadata.Length + (secret?.Length ?? 0) > 65536)
            throw new InvalidDataException("Oversized site IPsec helper request.");
        byte[] request = new byte[4 + metadata.Length + (secret?.Length ?? 0)];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(request, (uint)metadata.Length);
        metadata.CopyTo(request, 4); secret?.CopyTo(request, 4 + metadata.Length);
        return request;
    }

    private async Task WithConfiguration(Registration settings, string configuration, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var path = Path.Combine(packaged ? daemon!.StateDirectory : Folder, $"{Guid.NewGuid():N}.conf");
        try
        {
            using (var file = PrivateFile(path))
            using (var writer = new StreamWriter(file, new UTF8Encoding(false)))
                await writer.WriteAsync(configuration.AsMemory(), stop);
            await Checked(settings, stop, "--load-all", "--file", path, "--noprompt", "--clear");
        }
        finally { File.Delete(path); }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static FileStream PrivateFile(string path) => new FileInfo(path).Create(FileMode.CreateNew,
        FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity());

    private async Task<string> Checked(Registration settings, CancellationToken stop, params string[] arguments)
    {
        var result = await Swan(settings, stop, arguments);
        if (result.Code != 0) throw new IOException("Local IPsec operation unavailable");
        return result.Output;
    }

    private async Task<Command> Swan(Registration settings, CancellationToken stop, params string[] arguments)
    {
        if (packaged)
        {
            if (daemon?.Running != true) throw new IOException("Local IPsec daemon not running");
            var result = await daemon.RunAsync(stop, arguments);
            return new(result.ExitCode, result.StandardOutput);
        }
        string executable = Path.Combine(Folder, "swanctl.exe"), config = Path.Combine(Folder, "strongswan.conf");
        StorageSecurity.Verify(executable, true);
        StorageSecurity.Verify(config, true);
        using var binary = File.OpenRead(executable);
        if (Convert.ToHexStringLower(SHA256.HashData(binary)) != settings.SwanctlSha256)
            throw new InvalidDataException("Local IPsec client hash mismatch");
        var start = new ProcessStartInfo(executable) { WorkingDirectory = Folder, UseShellExecute = false,
            CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        start.Environment["STRONGSWAN_CONF"] = config;
        foreach (string arg in arguments) start.ArgumentList.Add(arg);
        start.ArgumentList.Add("--uri");
        start.ArgumentList.Add("unix://" + Path.Combine(Folder, "vici.sock").Replace('\\', '/'));
        using var process = Process.Start(start) ?? throw new IOException("Local IPsec client unavailable");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            var stdout = process.StandardOutput.ReadToEndAsync(deadline.Token);
            var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, deadline.Token);
            await Task.WhenAll(stderr, process.WaitForExitAsync(deadline.Token), stdout);
            return new(process.ExitCode, await stdout);
        }
        finally { if (!process.HasExited) process.Kill(true); }
    }

    internal static string Observe(string sas, Profile profile, bool enabled)
    {
        bool target = false, haveHeader = false, establishedIke = false, observedIke = false, validChild = false, malformed = false;
        bool matchingChild = false, installed = false, localMatches = false, remoteMatches = false, timingSeen = false;
        int targetCount = 0, childCount = 0, localCount = 0, remoteCount = 0, inCount = 0, outCount = 0;
        static bool ValidTrafficLine(string field, string direction)
        {
            string prefix = direction == "in" ? "in  " : "out ";
            if (!field.StartsWith(prefix, StringComparison.Ordinal)) return false;
            var value = Regex.Match(field[prefix.Length..], @"\A(?<spi>[0-9a-f]{8})(?:/[0-9a-f]{4})?(?: \((?:0x[0-9a-f]{8}(?:/0x[0-9a-f]{8})?(?:\|0x[0-9a-f]{8})?|-\|0x[0-9a-f]{8})\))?, {1,6}(?<bytes>0|[1-9][0-9]{0,19}) bytes, {1,5}(?<packets>0|[1-9][0-9]{0,19}) packets(?:, {1,5}(?<age>0|[1-9][0-9]{0,19})s ago)?\z", RegexOptions.CultureInvariant);
            return value.Success && uint.TryParse(value.Groups["spi"].Value, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint spi) && spi != 0 &&
                ulong.TryParse(value.Groups["bytes"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out _) &&
                ulong.TryParse(value.Groups["packets"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out _) &&
                (!value.Groups["age"].Success || ulong.TryParse(value.Groups["age"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out _));
        }
        void FinishChild()
        {
            if (!matchingChild) return;
            if (localCount > 1 || remoteCount > 1 || inCount > 1 || outCount > 1 ||
                (installed && (!timingSeen || inCount != 1 || outCount != 1 || localCount != 1 || remoteCount != 1))) malformed = true;
            validChild = installed && timingSeen && inCount == 1 && outCount == 1 && localCount == 1 && remoteCount == 1 && localMatches && remoteMatches;
            matchingChild = false;
        }
        foreach (var line in sas.Split('\n'))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (!char.IsWhiteSpace(line[0]))
            {
                FinishChild();
                var header = Regex.Match(line.TrimEnd('\r'), @"\A([^\s:]+): #([0-9]+), ([A-Z_]+), (IKEv[12]),", RegexOptions.CultureInvariant);
                if (!header.Success || !ulong.TryParse(header.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out ulong ikeId) || ikeId == 0)
                {
                    malformed = true; target = haveHeader = false; continue;
                }
                haveHeader = true;
                target = header.Groups[1].Value == profile.Name;
                if (!target) continue;
                if (++targetCount > 1) malformed = true;
                string state = header.Groups[3].Value;
                if (state is "REKEYING" or "REKEYED") malformed = true;
                string expectedVersion = profile.IkeVersion == "ikev2" ? "IKEv2" : "IKEv1";
                observedIke |= state is "ESTABLISHED" or "REKEYING" or "REKEYED";
                establishedIke = state == "ESTABLISHED" && header.Groups[4].Value == expectedVersion;
                childCount = 0;
            }
            else if (target)
            {
                string field = line.Trim();
                var header = Regex.Match(field, @"\A([^\s:]+): #([0-9]+),", RegexOptions.CultureInvariant);
                if (header.Success || field.StartsWith(profile.Child + ":", StringComparison.Ordinal))
                {
                    FinishChild();
                    if (!header.Success || !ulong.TryParse(header.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out ulong childId) || childId == 0)
                    { malformed = true; continue; }
                    if (++childCount > 1) malformed = true;
                    matchingChild = header.Groups[1].Value == profile.Child;
                    if (!matchingChild) continue;
                    localCount = remoteCount = inCount = outCount = 0; localMatches = remoteMatches = timingSeen = false;
                    var fields = Regex.Match(field, @"\A[^\s:]+: #[0-9]+, reqid (?<reqid>0|[1-9][0-9]{0,9})(?:, cpu (?<cpu>-|0|[1-9][0-9]{0,9}))?, (?<state>[A-Z_]{1,20}), TUNNEL(?:-in-UDP)?, ESP(?::[^\s,]{0,256})?\z", RegexOptions.CultureInvariant);
                    if (!fields.Success || !uint.TryParse(fields.Groups["reqid"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out uint observedRequestId) ||
                        (fields.Groups["cpu"].Success && fields.Groups["cpu"].Value != "-" &&
                            (!uint.TryParse(fields.Groups["cpu"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out uint cpu) || cpu == uint.MaxValue)))
                    { installed = false; malformed = true; continue; }
                    string childState = fields.Groups["state"].Value;
                    if (childState is "REKEYING" or "REKEYED") malformed = true;
                    installed = establishedIke && profile.RequestId != 0 && observedRequestId == profile.RequestId && childState == "INSTALLED";
                }
                else if (matchingChild)
                {
                    if (Regex.IsMatch(field, @"\Alocal\s+", RegexOptions.CultureInvariant)) { localCount++; localMatches = field == "local  " + profile.LocalSelector; }
                    else if (Regex.IsMatch(field, @"\Aremote\s+", RegexOptions.CultureInvariant)) { remoteCount++; remoteMatches = field == "remote " + profile.RemoteSelector; }
                    else if (field.StartsWith("installed", StringComparison.Ordinal))
                    {
                        var timing = Regex.Match(field, @"\Ainstalled (?<age>0|[1-9][0-9]{0,18})s ago(?:, rekeying in (?<rekey>0|-?[1-9][0-9]{0,18})s)?(?:, expires in (?<expiry>0|-?[1-9][0-9]{0,18})s)?\z", RegexOptions.CultureInvariant);
                        if (timingSeen || !timing.Success || !long.TryParse(timing.Groups["age"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out _) ||
                            (timing.Groups["rekey"].Success && !long.TryParse(timing.Groups["rekey"].Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _)) ||
                            (timing.Groups["expiry"].Success && !long.TryParse(timing.Groups["expiry"].Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _))) malformed = true;
                        timingSeen = true;
                    }
                    else if (field.StartsWith("in ", StringComparison.Ordinal)) { inCount++; if (!ValidTrafficLine(field, "in")) malformed = true; }
                    else if (field.StartsWith("out ", StringComparison.Ordinal)) { outCount++; if (!ValidTrafficLine(field, "out")) malformed = true; }
                    else malformed = true;
                }
            }
            else if (!haveHeader || line.TrimStart().StartsWith(profile.Name + ":", StringComparison.Ordinal) ||
                line.TrimStart().StartsWith(profile.Child + ":", StringComparison.Ordinal)) malformed = true;
        }
        FinishChild();
        if (malformed) return "unavailable";
        return validChild ? "established" : observedIke ? "partial" : enabled || targetCount != 0 ? "negotiating" : "inactive";
    }

    internal static Profile Parse(Intent intent, bool initiateOnNatPort = false, bool allowIkev2 = false)
    {
        if (!Digest(intent.ConfigurationSha256) || intent.ConfigurationSha256 != Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(intent.ConfigurationJson))))
            throw new InvalidDataException("Local IPsec configuration hash mismatch");
        using var doc = JsonDocument.Parse(intent.ConfigurationJson);
        var r = doc.RootElement;
        ConfigurationStore.Unique(r);
        string version = Text(r, "ike_version"); bool ikev2 = version == "ikev2";
        if (Text(r, "tunnel_id") != intent.TunnelId || !ProductConfiguration.Id(intent.TunnelId) || intent.TunnelId.Length > 48 ||
            version is not ("ikev1" or "ikev2") || ikev2 && !allowIkev2 || Text(r.GetProperty("network"), "mode") != "policy_based" ||
            Text(r.GetProperty("authentication"), "type") != "pre_shared_key" ||
            Optional(r, "mtu") || Optional(r, "mss"))
            throw new Refusal("windows_ipsec_profile_unsupported");
        string local = Text(r, "local_address"), remote = Endpoint(Text(r, "remote_endpoint"));
        static ushort Port(JsonElement document, string name, ushort fallback)
        {
            if (!document.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return fallback;
            if (value.ValueKind != JsonValueKind.Number || !value.TryGetUInt16(out var port) || port == 0)
                throw new Refusal("windows_ipsec_local_ports_invalid");
            return port;
        }
        ushort ikePort = Port(r, "local_ike_port", 500), nattPort = Port(r, "local_natt_port", 4500);
        if (ikePort == nattPort || ikePort == 4500 || nattPort == 500) throw new Refusal("windows_ipsec_local_ports_invalid");
        if (!allowIkev2 && (Optional(r, "local_ike_port") || Optional(r, "local_natt_port")))
            throw new Refusal("windows_ipsec_local_ports_require_packaged_engine");
        if (!IPAddress.TryParse(local, out var addr) || addr.AddressFamily != AddressFamily.InterNetwork || addr.ToString() != local)
            throw new Refusal("windows_ipsec_profile_unsupported");
        string bind = Text(r, "wan_interface");
        IPNetwork localNetwork = Selector(r.GetProperty("local_subnets"));
        IPNetwork remoteNetwork = Selector(r.GetProperty("remote_subnets"));
        if (localNetwork.Contains(remoteNetwork.BaseAddress) || remoteNetwork.Contains(localNetwork.BaseAddress))
            throw new Refusal("windows_ipsec_selectors_overlap");
        bool forwarding = localNetwork.PrefixLength != 32 || !localNetwork.BaseAddress.Equals(addr);
        string localId = Endpoint(Optional(r, "local_identity") ? Text(r, "local_identity") : local);
        string remoteId = Endpoint(Optional(r, "remote_identity") ? Text(r, "remote_identity") : remote);
        var profile = r.GetProperty("profile");
        bool auto = Text(profile, "mode") == "auto";
        if (!auto && Text(profile, "mode") != "manual") throw new Refusal("windows_ipsec_profile_unsupported");
        string ike = auto ? (ikev2 ? "aes256gcm16-prfsha256-ecp256" : "aes256-sha256-modp2048") : Suite(profile, "ike", "ike_group", ikev2);
        string esp = auto ? (ikev2 ? "aes256gcm16-ecp256" : "aes256-sha256-modp2048") : Suite(profile, "esp", "esp_pfs_group", ikev2);
        var ikeLife = auto ? 28800u : profile.GetProperty("ike_lifetime_seconds").GetUInt32();
        var espLife = auto ? 3600u : profile.GetProperty("esp_lifetime_seconds").GetUInt32();
        if (ikeLife is < 300 or > 86400 || espLife is < 120 or > 86400) throw new InvalidDataException("Invalid IPsec lifetimes");
        var reqid = r.GetProperty("request_id_base").GetUInt32();
        if (reqid == 0) throw new InvalidDataException("Invalid IPsec request ID");
        string name = "kvp-" + intent.TunnelId, child = name + (ikev2 ? "-net" : "-net-1");
        string port = initiateOnNatPort ? $"local_port = {nattPort}\nremote_port = 4500\nencap = yes\n" :
            ikePort == 500 ? "" : $"local_port = {ikePort}\n";
        string versionOptions = ikev2 ? "version = 2\nmobike = no" : "version = 1\naggressive = no\ndpd_timeout = 30s";
        string renewal = ikev2 ? $"rekey_time = {ikeLife - ikeLife / 10}s" : $"reauth_time = {ikeLife - ikeLife / 10}s";
        string jitter = ikev2 ? "" : "rand_time = 0s";
        string childRenewal = ikev2 ? $"rekey_time = {espLife - espLife / 10}s" : "";
        string rendered = FormattableString.Invariant($$"""
            connections {
              {{name}} {
                {{versionOptions}}
                local_addrs = {{local}}
                remote_addrs = {{remote}}
                {{port}}
                proposals = {{ike}}
                dpd_delay = 10s
                {{renewal}}
                over_time = {{ikeLife / 10}}s
                {{jitter}}
                local {
                  auth = psk
                  id = {{localId}}
                }
                remote {
                  auth = psk
                  id = {{remoteId}}
                }
                children {
                  {{child}} {
                    mode = tunnel
                    local_ts = {{localNetwork}}
                    remote_ts = {{remoteNetwork}}
                    esp_proposals = {{esp}}
                    life_time = {{espLife}}s
                    {{childRenewal}}
                    reqid = {{reqid}}
                    start_action = none
                    dpd_action = clear
                  }
                }
              }
            }
            """) + "\n";
        return new(name, child, rendered, localId, remoteId, localNetwork.ToString(), remoteNetwork.ToString(), bind, addr, forwarding, remote, version, reqid, ikePort, nattPort);
    }

    private static async Task<IPAddress> RequireRouteAsync(Profile profile, CancellationToken stop)
    {
        var addresses = IPAddress.TryParse(profile.RemoteEndpoint, out var address) ? [address] :
            (await Dns.GetHostAddressesAsync(profile.RemoteEndpoint, AddressFamily.InterNetwork, stop)).Distinct().ToArray();
        if (addresses is not [var remote] || remote.AddressFamily != AddressFamily.InterNetwork)
            throw new Refusal("windows_ipsec_route_unavailable");
        using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            probe.Connect(new IPEndPoint(remote, 500));
            if (probe.LocalEndPoint is IPEndPoint local && local.Address.Equals(profile.ServiceAddress)) return remote;
        }
        catch (SocketException) { }
        throw new Refusal("windows_ipsec_route_unavailable");
    }

    private static IPNetwork Selector(JsonElement selectors)
    {
        if (selectors.ValueKind != JsonValueKind.Array || selectors.GetArrayLength() != 1)
            throw new Refusal("windows_ipsec_single_prefix_required");
        string? prefix = selectors[0].ValueKind == JsonValueKind.String ? selectors[0].GetString() : null;
        if (!IPNetwork.TryParse(prefix, out var network) || network.BaseAddress.AddressFamily != AddressFamily.InterNetwork ||
            network.PrefixLength == 0 || network.ToString() != prefix)
            throw new Refusal("windows_ipsec_selector_invalid");
        return network;
    }

    private static void RequireInterface(Profile profile)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 0, 6000)) throw new PlatformNotSupportedException();
        var addressProperties = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.Name == profile.InterfaceName)
            .Select(n => n.GetIPProperties())
            .FirstOrDefault(p => p.UnicastAddresses.Any(a => a.Address.Equals(profile.ServiceAddress)));
        if (addressProperties is null) throw new Refusal("windows_ipsec_local_address_unavailable");
        if (profile.RequiresForwarding && !WindowsSiteRoute.IsIPv4ForwardingEnabled(addressProperties.GetIPv4Properties().Index))
            throw new Refusal("windows_ipsec_forwarding_required");
    }

    private static string Suite(JsonElement profile, string family, string group, bool ikev2)
    {
        string cipher = Text(profile, family + "_cipher"), integrity = Text(profile, family + "_integrity");
        string? dh = profile.GetProperty(group).GetString();
        if (cipher is not ("aes128" or "aes256") || integrity is not ("sha1" or "sha256" or "sha384") || ikev2 && integrity == "sha1" ||
            dh is not (null or "modp2048" or "modp3072" or "ecp256" or "ecp384"))
            throw new InvalidDataException("Invalid IPsec proposal");
        if (ikev2 && family == "esp" && integrity == "sha384")
            throw new Refusal("windows_ipsec_esp_integrity_unsupported");
        string proposal = $"{cipher}-{integrity}" + (ikev2 && family == "ike" ? $"-prf{integrity}" : "");
        return dh is null ? proposal : $"{proposal}-{dh}";
    }
    private static string Text(JsonElement node, string name) =>
        node.GetProperty(name).GetString() ?? throw new InvalidDataException("Missing Windows IPsec field");
    private static bool Optional(JsonElement node, string name) =>
        node.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null;
    private static string Endpoint(string value) =>
        Regex.IsMatch(value, @"\A@?[A-Za-z0-9][A-Za-z0-9.-]{0,252}\z", RegexOptions.CultureInvariant)
        ? value : throw new Refusal("windows_ipsec_profile_unsupported");
    private static bool Digest(string value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static bool Known(Exception e) => e is IOException or UnauthorizedAccessException or InvalidOperationException or JsonException or
        ArgumentException or KeyNotFoundException or System.ComponentModel.Win32Exception or OperationCanceledException or CryptographicException or FormatException;
}
