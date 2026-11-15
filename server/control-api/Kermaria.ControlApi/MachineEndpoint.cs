using System.Formats.Asn1;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Kermaria.ManagedAdapters;
using Microsoft.AspNetCore.Server.Kestrel.Https;

public sealed record AdcsEnrollmentSettings(string RequiredTemplateOid,string DomainDnsSuffix)
{
    internal EnrollmentCertificateIdentityPolicy CreatePolicy()=>new(RequiredTemplateOid,DomainDnsSuffix);
}
public sealed record MachineEndpointSettings(string Mode, string Addresses, int Port, string ServerCertificateSha256, string RootCertificateSha256,
    string? FreshCrlUrl = null, string? FreshCrlStateDirectory = null,string? FreshCrlSourceDistributionPoint=null,AdcsEnrollmentSettings? AdcsEnrollment=null, string? ManagedAdaptersRoot = null, string? ServerDnsName = null)
{
    public static MachineEndpointSettings? FromEnvironment()
    {
        var mode = Environment.GetEnvironmentVariable("KVPN_LAB_MACHINE_ENDPOINT") ?? "";
        var addresses = Environment.GetEnvironmentVariable("KVPN_LAB_MACHINE_ADDRESSES") ?? "";
        var portText = Environment.GetEnvironmentVariable("KVPN_LAB_MACHINE_PORT") ?? "";
        var server = Environment.GetEnvironmentVariable("KVPN_LAB_MACHINE_SERVER_CERT_SHA256") ?? "";
        var root = Environment.GetEnvironmentVariable("KVPN_LAB_MACHINE_CA_SHA256") ?? "";
        if (mode.Length == 0 && addresses.Length == 0 && portText.Length == 0 && server.Length == 0 && root.Length == 0) return null;
        return new(mode, addresses, int.TryParse(portText, out var port) ? port : -1, server, root);
    }
    public IPAddress[] ParseAddresses()
    {
        var items = Addresses.Split(',', StringSplitOptions.None);
        if (items.Length is < 1 or > 2 || items.Distinct(StringComparer.Ordinal).Count() != items.Length ||
            (Mode == "LAB_ONLY" ? items.Any(x => x is not ("198.18.10.1" or "198.18.20.1" or "198.18.30.1" or "10.253.10.1" or "10.253.20.1")) :
             Mode != "PREPRODUCTION_CANDIDATE" || items.Any(x => !IPAddress.TryParse(x, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || ip.ToString() != x || !PrivateAddress(ip))))
            throw new InvalidOperationException("Adresses du relais LAB_ONLY invalides.");
        return items.Select(IPAddress.Parse).ToArray();
    }
    private static bool PrivateAddress(IPAddress address) { var b = address.GetAddressBytes(); return b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168 || b[0] == 198 && b[1] is 18 or 19; }
    public void Validate(LabSettings lab)
    {
        // Machine update delivery is independent of the VPN engine. The L3 route still
        // requires engine configuration and returns unavailable without it.
        if (Mode != lab.DeploymentScope || Mode is not ("LAB_ONLY" or "PREPRODUCTION_CANDIDATE") || Port is < 1 or > 65535 ||
            !EngineStatusClient.ValidThumbprint(ServerCertificateSha256) || !EngineStatusClient.ValidThumbprint(RootCertificateSha256))
            throw new InvalidOperationException("Configuration mTLS machine LAB_ONLY incomplète ou invalide.");
        if (Mode == "PREPRODUCTION_CANDIDATE" && (FreshCrlUrl is null || FreshCrlStateDirectory is null))
            throw new InvalidOperationException("URL CRL fraîche et répertoire d'état requis en mode candidat.");
        if ((FreshCrlUrl is null) != (FreshCrlStateDirectory is null) || FreshCrlUrl is not null &&
            (!Uri.TryCreate(FreshCrlUrl, UriKind.Absolute, out var crl) || crl.Scheme != "http" || crl.UserInfo.Length != 0 || crl.Fragment.Length != 0 ||
             FreshCrlStateDirectory is null || !Path.IsPathFullyQualified(FreshCrlStateDirectory)))
            throw new InvalidOperationException("Configuration CRL fraîche invalide.");
        if(FreshCrlSourceDistributionPoint is not null&&(FreshCrlUrl is null||!Uri.TryCreate(FreshCrlSourceDistributionPoint,UriKind.Absolute,out var source)||source.Scheme is not ("http" or "ldap")||source.Fragment.Length!=0||source.UserInfo.Length!=0))throw new InvalidOperationException("Point source CRL invalide");
        if (ManagedAdaptersRoot is not null && !Path.IsPathFullyQualified(ManagedAdaptersRoot))
            throw new InvalidOperationException("Chemin de gestion machine invalide.");
        if (ServerDnsName is not null && !ValidServerDnsName(ServerDnsName))
            throw new InvalidOperationException("Nom DNS du serveur invalide.");
        _=AdcsEnrollment?.CreatePolicy();
        _ = ParseAddresses();
    }
    internal static bool ValidServerDnsName(string name) =>
        name.Length is > 0 and <= 253 && !IPAddress.TryParse(name, out _) &&
        Uri.CheckHostName(name) == UriHostNameType.Dns && name.Contains('.') &&
        name.Split('.').All(label => label.Length is > 0 and <= 63 && label[0] != '-' && label[^1] != '-' &&
            label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) &&
        name.Split('.')[^1].Any(char.IsAsciiLetter);
}

public sealed class MachineEndpoint : IDisposable
{
    private readonly MachineEndpointSettings settings;
    private readonly IPAddress[] addresses;
    private readonly X509Certificate2 server;
    private readonly X509Certificate2 root;
    private readonly FreshCrlAdmission? freshCrl;
    private readonly EnrollmentCertificateIdentityPolicy? identityPolicy;
    internal ManagedAdapterEndpoint? ManagedAdapters { get; }
    private MachineEndpoint(MachineEndpointSettings settings, X509Certificate2 server, X509Certificate2 root)
    {
        this.settings = settings; this.server = server; this.root = root; addresses = settings.ParseAddresses();
        identityPolicy=settings.AdcsEnrollment?.CreatePolicy();
        if (settings.ManagedAdaptersRoot is { } managedRoot)
        {
            UpdateStorageProtection.CheckDirectory(managedRoot);
            ManagedAdapters = new(managedRoot);
        }
        if (settings.FreshCrlUrl is not null)
            freshCrl = new(settings, root.RawData, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile,
                (leaf,issuer,pin,url,state,token)=>Kermaria.Crl.FreshCrlVerifier.VerifyLeafAsync(leaf,issuer,pin,url.AbsoluteUri,state,TimeSpan.FromSeconds(10),token,settings.FreshCrlSourceDistributionPoint));
    }

    internal static X509Certificate2 LoadCertificate(StoreName name, string sha256)
    {
        using var store = new X509Store(name, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var matches = store.Certificates.Cast<X509Certificate2>().Where(c => Convert.ToHexStringLower(SHA256.HashData(c.RawData)) == sha256).ToArray();
        if (matches.Length == 0 || (matches.Length != 1 && (name != StoreName.Root || matches.Any(c=>!c.RawData.AsSpan().SequenceEqual(matches[0].RawData))))) throw new InvalidOperationException("Certificat machine absent ou ambigu.");
        return matches[0];
    }

    internal static X509Certificate2 LoadTrustedRoot(string sha256)
    {
        var certificate = LoadCertificate(StoreName.Root, sha256);
        if (!certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority) ||
            certificate.NotBefore.ToUniversalTime() > DateTime.UtcNow || certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
        { certificate.Dispose(); throw new InvalidOperationException("Racine LAB_ONLY absente ou invalide."); }
        return certificate;
    }

    public static MachineEndpoint Load(MachineEndpointSettings settings)
    {
        if (settings.FreshCrlUrl is not null)
            UpdateStorageProtection.CheckDirectory(settings.FreshCrlStateDirectory ?? throw new InvalidDataException("Répertoire CRL fraîche absent."));
        var server = LoadCertificate(StoreName.My, settings.ServerCertificateSha256);
        X509Certificate2? root = null;
        try
        {
            root = LoadCertificate(StoreName.Root, settings.RootCertificateSha256);
            if (!server.HasPrivateKey || !root.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority) ||
                !ValidateChain(server, root, null, "1.3.6.1.5.5.7.3.1") || !HasServerIdentity(server, settings))
                throw new InvalidOperationException("Certificat serveur LAB_ONLY invalide, révoqué ou sans SAN des relais.");
            return new(settings, server, root);
        }
        catch { server.Dispose(); root?.Dispose(); throw; }
    }

    public static bool ValidateChain(X509Certificate2 certificate, X509Certificate2 root, X509Chain? presentedChain, string eku)
    {
        try
        {
            var purposes = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToArray();
            if (purposes.Length != 1 || !purposes[0].EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == eku) ||
                DateTime.UtcNow < root.NotBefore.ToUniversalTime() || DateTime.UtcNow >= root.NotAfter.ToUniversalTime()) return false;
            using var chain = new X509Chain();
            chain.ChainPolicy = CreateChainPolicy(root, eku);
            if (presentedChain is not null)
                foreach (var element in presentedChain.ChainElements.Cast<X509ChainElement>().Skip(1)) chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            return chain.Build(certificate) && chain.ChainElements.Count >= 2 &&
                CryptographicOperations.FixedTimeEquals(chain.ChainElements[^1].Certificate.RawData, root.RawData);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException) { return false; }
    }

    public bool ValidateUpdateEnrollmentCertificate(X509Certificate2 certificate) =>
        ValidateChain(certificate, root, null, "1.3.6.1.5.5.7.3.2");

    internal Task VerifyFreshEnrollmentCrlAsync(X509Certificate2 certificate, CancellationToken token) =>
        freshCrl is null ? throw new InvalidDataException("CRL fraîche non configurée.") : freshCrl.VerifyAsync(certificate, token);
    internal bool FreshCrlEnabled => freshCrl is not null;

    private static X509ChainPolicy CreateChainPolicy(X509Certificate2 root, string eku)
    {
        var policy = new X509ChainPolicy {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online,
            RevocationFlag = X509RevocationFlag.ExcludeRoot,
            DisableCertificateDownloads = true,
            VerificationFlags = X509VerificationFlags.NoFlag,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(2)
        };
        policy.CustomTrustStore.Add(root);
        policy.ApplicationPolicy.Add(new Oid(eku));
        return policy;
    }

    internal static bool HasServerIdentity(X509Certificate2 certificate, MachineEndpointSettings settings)
    {
        if (settings.ServerDnsName is null) return HasIpSans(certificate, settings.ParseAddresses());
        if (!MachineEndpointSettings.ValidServerDnsName(settings.ServerDnsName)) return false;
        try
        {
            var sans = certificate.Extensions.Cast<X509Extension>().Where(e => e.Oid?.Value == "2.5.29.17").ToArray();
            if (sans.Length != 1) return false;
            var reader = new AsnReader(sans[0].RawData, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            var dnsTag = new Asn1Tag(TagClass.ContextSpecific, 2);
            bool found = false;
            while (sequence.HasData)
            {
                if (sequence.PeekTag().HasSameClassAndValue(dnsTag))
                    found |= string.Equals(sequence.ReadCharacterString(UniversalTagNumber.IA5String, dnsTag), settings.ServerDnsName, StringComparison.OrdinalIgnoreCase);
                else sequence.ReadEncodedValue();
            }
            reader.ThrowIfNotEmpty();
            return found;
        }
        catch (Exception ex) when (ex is AsnContentException or ArgumentException or CryptographicException) { return false; }
    }

    private static bool HasIpSans(X509Certificate2 certificate, IPAddress[] required)
    {
        try
        {
            var sans = certificate.Extensions.Cast<X509Extension>().Where(e => e.Oid?.Value == "2.5.29.17").ToArray();
            if (sans.Length != 1) return false;
            var reader = new AsnReader(sans[0].RawData, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            var found = new HashSet<IPAddress>();
            var ipTag = new Asn1Tag(TagClass.ContextSpecific, 7);
            while (sequence.HasData)
            {
                if (sequence.PeekTag().HasSameClassAndValue(ipTag)) found.Add(new IPAddress(sequence.ReadOctetString(ipTag)));
                else sequence.ReadEncodedValue();
            }
            reader.ThrowIfNotEmpty();
            return required.All(found.Contains);
        }
        catch (Exception ex) when (ex is AsnContentException or ArgumentException) { return false; }
    }

    public void Configure(KestrelServerOptions options)
    {
        foreach (var address in addresses)
            options.Listen(address, settings.Port, listen => {
                listen.Protocols = HttpProtocols.Http1;
                listen.UseHttps(https => {
                    https.ServerCertificate = server;
                    https.SslProtocols = SslProtocols.Tls13;
                    https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                    https.OnAuthenticate = (_, ssl) => ssl.CertificateChainPolicy = CreateChainPolicy(root, "1.3.6.1.5.5.7.3.2");
                    https.ClientCertificateValidation = (cert, chain, _) => cert is not null && ValidateChain(cert, root, chain, "1.3.6.1.5.5.7.3.2");
                });
            });
    }
    public bool IsListener(HttpContext context) => context.Connection.LocalPort == settings.Port &&
        context.Connection.LocalIpAddress is { } local && addresses.Any(a => a.Equals(local));

    public async Task Handle(HttpContext context, string organization, EngineStatusClient engine, LabState audit, string correlation, UpdateMachineJournal? machineJournal = null, UpdateStore? updateStore = null, MachineUpdateDelivery? delivery = null, MachineInventoryStore? inventory = null, TimeProvider? clock = null, UpdateRenewalService? renewal = null, NetworkGrantAuthority? networkAuthority = null)
    {
        if (settings.Mode == "PREPRODUCTION_CANDIDATE" || freshCrl is not null) {
            var crlActor = new Principal("machine", "machine", organization);
            if (!audit.Audit(crlActor, "machine.crl.fresh", "", "attempt", correlation)) { context.Response.StatusCode = 503; return; }
            try {
                var peer = await context.Connection.GetClientCertificateAsync(context.RequestAborted) ?? throw new InvalidDataException("Certificat client absent.");
                if (freshCrl is null) throw new InvalidDataException("CRL fraîche absente.");
                await freshCrl.VerifyAsync(server, context.RequestAborted);
                await freshCrl.VerifyAsync(peer, context.RequestAborted);
            } catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested) { throw; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or CryptographicException or HttpRequestException or OperationCanceledException or System.Security.SecurityException or ArgumentException or FormatException or PlatformNotSupportedException or JsonException) {
                audit.Audit(crlActor, "machine.crl.fresh", "", "unavailable_or_refused", correlation);
                context.Response.StatusCode = 503; return;
            }
            if (!audit.Audit(crlActor, "machine.crl.fresh", "", "verified", correlation)) { context.Response.StatusCode = 503; return; }
        }
        if (context.Request.IsHttps && context.Request.Path == ManagementChannel.Path && HttpMethods.IsGet(context.Request.Method))
        {
            if (ManagedAdapters is null) { context.Response.StatusCode = 404; return; }
            var device = await AuthenticateUpdateClient(context, organization, audit);
            var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
            var managedActor = new Principal("managed-device", "machine", organization);
            if (device is null || certificate is null)
            {
                context.Response.StatusCode = audit.Audit(managedActor, "machine.managed.channel", "", "denied", correlation) ? 403 : 503;
                return;
            }
            async Task<bool> Reauthorize(CancellationToken token)
            {
                if (freshCrl is not null)
                    await freshCrl.VerifyAsync(certificate, token);
                return await AuthenticateUpdateClient(context, organization, audit) == device;
            }
            await ManagedAdapters.HandleAsync(context, organization, device,
                Convert.ToHexStringLower(SHA256.HashData(certificate.RawData)), Reauthorize, audit,
                correlation, clock ?? TimeProvider.System);
            return;
        }
        if(context.Request.Path=="/machine/v1/network-access/grant" && context.Request.IsHttps && HttpMethods.IsGet(context.Request.Method)) {
            var networkActor=new Principal("network-client","machine",organization);
            if(!audit.Audit(networkActor,"machine.network.grant","","attempt",correlation)){context.Response.StatusCode=503;return;}
            if(context.Request.Headers.ContainsKey("Authorization")||context.Request.Headers.ContainsKey("Cookie")||context.Request.Headers.ContainsKey("Origin")||
                context.Request.Query.Count!=2||context.Request.Query["clientId"].Count!=1||context.Request.Query["gateway"].Count!=1||
                !LabSettings.ValidId(context.Request.Query["clientId"].ToString())||context.Request.Query["gateway"].ToString() is not ("0" or "1")) {context.Response.StatusCode=400;return;}
            if(networkAuthority is null){context.Response.StatusCode=503;return;}
            try {
                var certificate=await context.Connection.GetClientCertificateAsync(context.RequestAborted)??throw new MachineAuthorizationDeniedException();
                string pin=Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(certificate.RawData));
                var grant=networkAuthority.Issue(context.Request.Query["clientId"].ToString(),pin,context.Request.Query["gateway"]=="1",(clock??TimeProvider.System).GetUtcNow());
                if(!audit.Audit(networkActor,"machine.network.grant",context.Request.Query["clientId"].ToString(),"issued",correlation)){context.Response.StatusCode=503;return;}
                await context.Response.WriteAsJsonAsync(grant,context.RequestAborted);
            } catch(MachineAuthorizationDeniedException){audit.Audit(networkActor,"machine.network.grant","","denied",correlation);context.Response.StatusCode=403;}
            catch(Exception error) when(error is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or InvalidDataException or JsonException or ArgumentException){audit.Audit(networkActor,"machine.network.grant","","unavailable",correlation);context.Response.StatusCode=503;}
            return;
        }
        if (context.Request.IsHttps && context.Request.Path == "/machine/v1/updates/renew" && HttpMethods.IsPost(context.Request.Method))
        {
            await HandleRenewal(context, organization, audit, correlation, renewal, clock ?? TimeProvider.System);
            return;
        }
        if (context.Request.IsHttps && context.Request.Path == "/machine/v1/updates/catalog" && HttpMethods.IsGet(context.Request.Method))
        {
            await HandleUpdateCatalog(context, organization, audit, correlation, updateStore);
            return;
        }
        if (context.Request.IsHttps && context.Request.Path == "/machine/v1/updates/poll" && HttpMethods.IsGet(context.Request.Method))
        {
            await HandleUpdatePoll(context, organization, audit, correlation, delivery);
            return;
        }
        if (context.Request.IsHttps && context.Request.Path.StartsWithSegments("/machine/v1/updates/packages") && HttpMethods.IsGet(context.Request.Method))
        {
            await HandleUpdatePackage(context, organization, audit, correlation, delivery);
            return;
        }
        if (context.Request.IsHttps && context.Request.Path == "/machine/v1/updates/inventory" && HttpMethods.IsPost(context.Request.Method))
        {
            await HandleInventory(context, organization, audit, correlation, inventory, clock ?? TimeProvider.System);
            return;
        }
        if (context.Request.IsHttps && context.Request.Path == "/machine/v1/updates/results" && HttpMethods.IsPost(context.Request.Method))
        {
            await HandleUpdateResult(context, organization, audit, correlation, machineJournal, updateStore);
            return;
        }
        if (!context.Request.IsHttps || context.Request.Path != "/machine/v1/effective-l3" || !HttpMethods.IsGet(context.Request.Method))
        { context.Response.StatusCode = 404; return; }
        var actor = new Principal("machine", "machine", organization);
        if (!audit.Audit(actor, "machine.l3.read", "", "attempt", correlation)) { context.Response.StatusCode = 503; return; }
        var result = await Read(context, organization, engine);
        if (!audit.Audit(actor, "machine.l3.read", "", result.Status == 200 ? "allowed" : "denied", correlation))
        { context.Response.StatusCode = 503; return; }
        context.Response.StatusCode = result.Status;
        if (result.Result is not null) await context.Response.WriteAsJsonAsync(result.Result, context.RequestAborted);
    }

    private static Uri PackageOrigin(HttpContext context)
    {
        var address = context.Connection.LocalIpAddress ?? throw new InvalidDataException("Adresse machine absente.");
        return new UriBuilder(Uri.UriSchemeHttps, address.ToString(), context.Connection.LocalPort).Uri;
    }

    private async Task HandleUpdatePoll(HttpContext context, string organization, LabState audit, string correlation, MachineUpdateDelivery? delivery)
    {
        var actor = new Principal("machine", "machine", organization);
        if (!audit.Audit(actor, "machine.update.poll", "", "attempt", correlation)) { context.Response.StatusCode = 503; return; }
        var client = await AuthenticateUpdateClient(context, organization, audit);
        if (client is null) { context.Response.StatusCode = audit.Audit(actor, "machine.update.poll", "", "denied", correlation) ? 403 : 503; return; }
        SignedUpdateCatalog? order = null;
        var outcome = "unavailable"; var status = 503;
        try
        {
            if (delivery is not null)
            {
                var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
                if (certificate is null) throw new MachineAuthorizationDeniedException();
                order = delivery.Poll(audit, organization, client, Convert.ToHexStringLower(SHA256.HashData(certificate.RawData)),
                    PackageOrigin(context), DateTimeOffset.UtcNow);
                outcome = order is null ? "idle" : "issued";
                status = order is null ? 204 : 200;
            }
        }
        catch (MachineAuthorizationDeniedException) { outcome = "denied"; status = 403; }
        catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException or CryptographicException or PlatformNotSupportedException or System.Security.SecurityException)
        { outcome = "unavailable"; status = 503; }
        if (!audit.Audit(actor, "machine.update.poll", client, outcome, correlation)) { context.Response.StatusCode = 503; return; }
        context.Response.StatusCode = status;
        if (order is not null) await context.Response.WriteAsJsonAsync(order, context.RequestAborted);
    }

    private async Task HandleUpdatePackage(HttpContext context, string organization, LabState audit, string correlation, MachineUpdateDelivery? delivery)
    {
        var actor = new Principal("machine", "machine", organization);
        if (!audit.Audit(actor, "machine.update.package", "", "attempt", correlation)) { context.Response.StatusCode = 503; return; }
        var client = await AuthenticateUpdateClient(context, organization, audit);
        if (client is null) { context.Response.StatusCode = audit.Audit(actor, "machine.update.package", "", "denied", correlation) ? 403 : 503; return; }
        FileStream? file = null; var outcome = "unavailable"; var status = 503;
        try
        {
            var parts = context.Request.Path.Value?.Split('/', StringSplitOptions.RemoveEmptyEntries) ?? [];
            if (parts.Length != 7 || parts[0] != "machine" || parts[1] != "v1" || parts[2] != "updates" || parts[3] != "packages" ||
                !long.TryParse(parts[4], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var revision) ||
                revision <= 0 || parts[4] != revision.ToString(System.Globalization.CultureInfo.InvariantCulture) ||
                !UpdateAuthority.ValidProductVersion(parts[5]) || !parts[6].EndsWith(".msi", StringComparison.Ordinal) ||
                !UpdateStore.ValidSigner(parts[6][..^4])) throw new InvalidDataException("Chemin de paquet invalide.");
            if (delivery is not null)
            {
                var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
                if (certificate is null) throw new MachineAuthorizationDeniedException();
                file = delivery.OpenPackage(audit, organization, client, Convert.ToHexStringLower(SHA256.HashData(certificate.RawData)),
                    PackageOrigin(context), revision, parts[5], parts[6][..^4], DateTimeOffset.UtcNow);
                outcome = "prepared"; status = 200;
            }
        }
        catch (MachineAuthorizationDeniedException) { outcome = "denied"; status = 403; }
        catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException or CryptographicException or PlatformNotSupportedException or System.Security.SecurityException)
        { outcome = "unavailable"; status = 503; }
        if (!audit.Audit(actor, "machine.update.package", client, outcome, correlation)) { file?.Dispose(); context.Response.StatusCode = 503; return; }
        context.Response.StatusCode = status;
        if (file is not null)
        {
            await using (file)
            {
                context.Response.ContentType = "application/octet-stream";
                context.Response.ContentLength = file.Length;
                context.Response.Headers.CacheControl = "no-store";
                await file.CopyToAsync(context.Response.Body, context.RequestAborted);
            }
        }
    }

    private async Task HandleUpdateCatalog(HttpContext context, string organization, LabState audit, string correlation, UpdateStore? store)
    {
        var actor = new Principal("machine", "machine", organization);
        if (!audit.Audit(actor, "machine.update.catalog", "", "attempt", correlation)) { context.Response.StatusCode = 503; return; }
        var client = await AuthenticateUpdateClient(context, organization, audit);
        if (client is null) { context.Response.StatusCode = audit.Audit(actor, "machine.update.catalog", "", "denied", correlation) ? 403 : 503; return; }
        SignedUpdateCatalog? envelope = null;
        try {
            var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
            if (store is not null && certificate is not null)
                envelope = audit.UpdateEnrollments.WithApproved(organization, entries => {
                    if (UpdateMachineIdentity.Resolve(certificate, entries, DateTimeOffset.UtcNow,identityPolicy) != client) throw new MachineAuthorizationDeniedException();
                    return store.ReadAuthorizedCatalog(organization, client, Convert.ToHexStringLower(SHA256.HashData(certificate.RawData)), DateTimeOffset.UtcNow);
                });
        } catch (MachineAuthorizationDeniedException) {
            context.Response.StatusCode = audit.Audit(actor, "machine.update.catalog", client, "denied", correlation) ? 403 : 503; return;
        } catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException or CryptographicException) { }
        if (!audit.Audit(actor, "machine.update.catalog", client, envelope is null ? "unavailable" : "served", correlation)) { context.Response.StatusCode = 503; return; }
        if (envelope is null) { context.Response.StatusCode = 503; return; }
        await context.Response.WriteAsJsonAsync(envelope, context.RequestAborted);
    }

    private async Task<string?> AuthenticateUpdateClient(HttpContext context, string organization, LabState audit)
    {
        if (context.Request.Headers.ContainsKey("Authorization") || context.Request.Headers.ContainsKey("Cookie") ||
            context.Request.Headers.ContainsKey("Origin") || context.Request.Query.Count != 0) return null;
        var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
        return certificate is not null && ValidateChain(certificate, root, null, "1.3.6.1.5.5.7.3.2")
            ? UpdateMachineIdentity.Resolve(certificate, audit.UpdateEnrollments.Read(organization), DateTimeOffset.UtcNow,identityPolicy) : null;
    }

    private async Task HandleRenewal(HttpContext context, string organization, LabState audit, string correlation, UpdateRenewalService? renewal, TimeProvider clock)
    {
        var actor = new Principal("machine", "machine", organization);
        if (!audit.Audit(actor, "machine.update.renew", "", "attempt", correlation)) { context.Response.StatusCode = 503; return; }
        var status = 503; var outcome = "unavailable"; UpdateRenewalReply? reply = null; string? client = null;
        try {
            client = await AuthenticateUpdateClient(context, organization, audit);
            if (client is null) throw new MachineAuthorizationDeniedException();
            if (!context.Request.HasJsonContentType() || context.Request.Headers["Idempotency-Key"].Count != 1 || context.Request.ContentLength > 2048)
                throw new InvalidDataException("Requête invalide.");
            using var output = new MemoryStream(); var buffer = new byte[512]; int count;
            while ((count = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) != 0) {
                if (output.Length + count > 2048) throw new InvalidDataException("Requête trop volumineuse.");
                output.Write(buffer, 0, count);
            }
            using var json = System.Text.Json.JsonDocument.Parse(output.ToArray());
            UpdateStore.NoDuplicates(json.RootElement);
            var options = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web) { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true };
            var request = json.Deserialize<UpdateRenewalRequest>(options) ?? throw new InvalidDataException("Requête absente.");
            if (!Guid.TryParseExact(context.Request.Headers["Idempotency-Key"].ToString(), "D", out var key) || request.RequestId != key) throw new InvalidDataException("Idempotence invalide.");
            if (renewal is not null) {
                var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted) ?? throw new MachineAuthorizationDeniedException();
                var thumb = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));
                reply = audit.UpdateEnrollments.WithApproved(organization, entries => {
                    if (UpdateMachineIdentity.Resolve(certificate, entries, clock.GetUtcNow(),identityPolicy) != client) throw new MachineAuthorizationDeniedException();
                    return renewal.Renew(organization, client, thumb, request, entries, clock.GetUtcNow());
                });
                status = 200; outcome = "issued_or_replayed";
            }
        } catch (MachineAuthorizationDeniedException) { status = 403; outcome = "denied"; }
        catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException or FormatException) { status = 409; outcome = "refused"; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or PlatformNotSupportedException or System.Security.SecurityException) { status = 503; outcome = "unavailable"; }
        if (!audit.Audit(actor, "machine.update.renew", client ?? "", outcome, correlation)) { context.Response.StatusCode = 503; return; }
        context.Response.StatusCode = status;
        if (reply is not null) await context.Response.WriteAsJsonAsync(reply, context.RequestAborted);
    }

    private async Task HandleInventory(HttpContext context, string organization, LabState audit, string correlation, MachineInventoryStore? inventory, TimeProvider clock)
    {
        var actor = new Principal("machine", "machine", organization);
        if (!audit.Audit(actor, "machine.inventory.report", "", "attempt", correlation)) { context.Response.StatusCode = 503; return; }
        var client = await AuthenticateUpdateClient(context, organization, audit);
        if (client is null) { context.Response.StatusCode = audit.Audit(actor, "machine.inventory.report", "", "denied", correlation) ? 403 : 503; return; }
        var outcome = "unavailable"; var status = 503;
        try {
            if (!context.Request.HasJsonContentType() || context.Request.Headers["Idempotency-Key"].Count != 1 || context.Request.ContentLength > 2048)
                throw new InvalidDataException("Relevé invalide.");
            using var output = new MemoryStream(); var buffer = new byte[512]; int count;
            while ((count = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) != 0) {
                if (output.Length + count > 2048) throw new InvalidDataException("Relevé trop volumineux.");
                output.Write(buffer, 0, count);
            }
            var key = context.Request.Headers["Idempotency-Key"].ToString();
            var report = MachineInventoryStore.Parse(output.ToArray(), key);
            if (inventory is not null) {
                var cert = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
                if (cert is null) throw new InvalidDataException("Certificat absent.");
                try {
                    var created = audit.UpdateEnrollments.WithApproved(organization, entries => {
                        if (UpdateMachineIdentity.Resolve(cert, entries, clock.GetUtcNow(),identityPolicy) != client) throw new MachineAuthorizationDeniedException();
                        return inventory.Record(organization, client, Convert.ToHexStringLower(SHA256.HashData(cert.RawData)), key, report, clock.GetUtcNow());
                    });
                    outcome = created ? "recorded" : "replay"; status = 200;
                } catch (MachineAuthorizationDeniedException) { outcome = "denied"; status = 403; }
                catch (MachineInventoryConflictException) { outcome = "conflict"; status = 409; }
                catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException or System.Security.SecurityException) { outcome = "unavailable"; status = 503; }
            }
        } catch (InvalidDataException) { outcome = "invalid"; status = 400; }
        if (!audit.Audit(actor, "machine.inventory.report", client, outcome, correlation)) { context.Response.StatusCode = 503; return; }
        context.Response.StatusCode = status;
    }

    // Un accusé positif exige un ordre préalable et un résultat persisté lié à cette identité.
    private async Task HandleUpdateResult(HttpContext context, string organization, LabState audit, string correlation, UpdateMachineJournal? journal, UpdateStore? store)
    {
        var actor = new Principal("machine", "machine", organization);
        if (!audit.Audit(actor, "machine.update.result", "", "attempt", correlation)) { context.Response.StatusCode = 503; return; }
        var client = await AuthenticateUpdateClient(context, organization, audit);
        if (client is null) {
            context.Response.StatusCode = audit.Audit(actor, "machine.update.result", "", "denied", correlation) ? 403 : 503;
            return;
        }
        var result = "unavailable"; var status = 503;
        try {
            if (!context.Request.HasJsonContentType() || context.Request.Headers["Idempotency-Key"].Count != 1 || context.Request.ContentLength > 4096)
                throw new InvalidDataException("Résultat invalide.");
            using var output = new MemoryStream(); var buffer = new byte[1024]; int read;
            while ((read = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) != 0) {
                if (output.Length + read > 4096) throw new InvalidDataException("Résultat trop volumineux.");
                output.Write(buffer, 0, read);
            }
            var bytes = output.ToArray();
            var key = context.Request.Headers["Idempotency-Key"].ToString();
            _ = UpdateMachineResultContract.Parse(bytes, key);
            if (journal is not null && store is not null) {
                var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
                if (certificate is null) throw new InvalidDataException("Certificat absent.");
                var thumb = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));
                try {
                    var created = audit.UpdateEnrollments.WithApproved(organization, entries => {
                        if (UpdateMachineIdentity.Resolve(certificate, entries, DateTimeOffset.UtcNow,identityPolicy) != client) throw new MachineAuthorizationDeniedException();
                        return store.RecordAuthorizedResult(journal, organization, client, thumb, bytes, key, DateTimeOffset.UtcNow);
                    });
                    result = created ? "recorded" : "replay"; status = 200;
                }
                catch (MachineAuthorizationDeniedException) { result = "denied"; status = 403; }
                catch (MachineResultConflictException) { result = "refused"; status = 409; }
                catch (InvalidDataException) { result = "unavailable"; status = 503; }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { result = "unavailable"; status = 503; }
            }
        } catch (InvalidDataException) { result = "invalid"; status = 400; }
        if (!audit.Audit(actor, "machine.update.result", client, result, correlation)) { context.Response.StatusCode = 503; return; }
        context.Response.StatusCode = status;
    }

    private async Task<(int Status, EffectiveL3Grant? Result)> Read(HttpContext context, string organization, EngineStatusClient engine)
    {
        var query = context.Request.Query;
        if (context.Request.Headers.ContainsKey("Authorization") || context.Request.Headers.ContainsKey("Cookie") || context.Request.Headers.ContainsKey("Origin") ||
            query.Count != 3 || !query.TryGetValue("hubId", out var hubs) || hubs.Count != 1 || !LabSettings.ValidId(hubs.ToString()) ||
            !query.TryGetValue("portId", out var ports) || ports.Count != 1 ||
            !uint.TryParse(ports.ToString(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var port) ||
            port == 0 || port.ToString(System.Globalization.CultureInfo.InvariantCulture) != ports.ToString() ||
            !query.TryGetValue("generation", out var generations) || generations.Count != 1 || !EngineStatusClient.ValidGeneration(generations.ToString())) return (400, null);
        var cert = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
        if (cert is null || !ValidateChain(cert, root, null, "1.3.6.1.5.5.7.3.2")) return (403, null);
        var thumb = Convert.ToHexStringLower(SHA256.HashData(cert.RawData));
        return await ResolveGrant(engine, organization, hubs.ToString(), port, generations.ToString(), thumb, context.RequestAborted);
    }

    public static async Task<(int Status, EffectiveL3Grant? Result)> ResolveGrant(EngineStatusClient engine, string organization,
        string hub, uint port, string generation, string thumb, CancellationToken cancellation)
    {
        var snapshot = await engine.ReadEffectiveSessions(organization, cancellation);
        if (snapshot is null || snapshot.Revision == "0") return (503, null);
        var session = snapshot.Sessions.SingleOrDefault(s => s.HubId == hub && s.PortId == port);
        if (session is null || session.Generation != generation || session.CertificateThumbprint != thumb) return (403, null);
        return await engine.ReadEffectiveL3(organization, session.HubId, port, thumb, snapshot.Revision, session.Generation, cancellation);
    }
    public void Dispose() { server.Dispose(); root.Dispose(); }
}
