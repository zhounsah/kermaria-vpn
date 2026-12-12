using System.Net;
using System.Security.Authentication;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Server.Kestrel.Core;

// Opt-in wiring of the existing native broker. Configuration only attaches
// prepared rights and providers; it never creates a network or admits a client
// without both the Kerberos assertion and the enrolled machine certificate.
internal sealed class CommercialNativeBrokerHost : IDisposable
{
    private sealed record Settings(string Schema, string Organization, string Hub, string UserListenAddress, string MachineListenAddress,
        int UserListenPort, string GrantSigningCertificateSha256, ManagedNativeApiSettings Channel);

    private readonly Settings settings;
    private readonly IPAddress userAddress;
    private readonly IPAddress machineAddress;
    private readonly IPAddress managementAddress;
    private readonly Uri managementUri;
    private readonly X509Certificate2 certificate;
    private readonly X509Certificate2 clientRoot;
    private readonly NetworkAccessStore access;
    private readonly NetworkGrantAuthority authority;
    private readonly ManagedNativeApi broker;
    private readonly string auditPath;
    private readonly object auditGate = new();

    private CommercialNativeBrokerHost(Settings settings, IPAddress userAddress, IPAddress machineAddress, IPAddress managementAddress,
        Uri managementUri, X509Certificate2 certificate, X509Certificate2 clientRoot,
        NetworkAccessStore access, NetworkGrantAuthority authority, ManagedNativeApi broker)
    {
        this.settings = settings;
        this.userAddress = userAddress;
        this.machineAddress = machineAddress;
        this.managementAddress = managementAddress;
        this.managementUri = managementUri;
        this.certificate = certificate;
        this.clientRoot = clientRoot;
        this.access = access;
        this.authority = authority;
        this.broker = broker;
        auditPath = Path.Combine(settings.Channel.RootPath, "commercial-native-audit.jsonl");
    }

    internal static CommercialNativeBrokerHost? Load(string directory, ConfigurationStore store, Uri managementUri,
        bool standaloneIpsec)
    {
        string path = Path.Combine(directory, "commercial-native-broker.json");
        if (!File.Exists(path)) return null;
        if (!OperatingSystem.IsWindows() || standaloneIpsec || !EngineProvisionApi.HasStandaloneRenewalAuthority(directory, store))
            throw new InvalidDataException("The native broker requires an explicitly configured standalone Windows server");
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem) throw new UnauthorizedAccessException("The native broker requires LocalSystem");
        StorageSecurity.Verify(path, true);
        if (new FileInfo(path).Length > 131072) throw new InvalidDataException("Native broker configuration too large");
        var settings = ManagedNativeContract.Read<Settings>(File.ReadAllBytes(path));
        if (settings.Channel is null) throw new InvalidDataException("Native broker channel is missing");
        settings.Channel.Validate();
        string root = Path.GetFullPath(Path.Combine(directory, "native-broker"));
        if (settings.Schema != "kermaria-commercial-native-broker-v1" ||
            !ManagedNativeContract.Id(settings.Organization) || !ManagedNativeContract.Id(settings.Hub) ||
            !string.Equals(Path.GetFullPath(settings.Channel.RootPath), root, StringComparison.OrdinalIgnoreCase) ||
            !ManagedNativeContract.Hash(settings.GrantSigningCertificateSha256) ||
            string.Equals(settings.GrantSigningCertificateSha256, settings.Channel.ServerCertificateSha256, StringComparison.OrdinalIgnoreCase) ||
            !IPAddress.TryParse(settings.UserListenAddress, out var userAddress) ||
            userAddress.Equals(IPAddress.Any) || userAddress.Equals(IPAddress.IPv6Any) ||
            !IPAddress.TryParse(settings.MachineListenAddress, out var machineAddress) ||
            settings.UserListenPort is < 1 or > 65535 || settings.UserListenPort == settings.Channel.Port ||
            managementUri.Port == 0 || managementUri.Port == settings.Channel.Port || managementUri.Port == settings.UserListenPort ||
            !store.Read().Hubs.Any(hub => hub.Id == settings.Hub && hub.OrganizationId == settings.Organization))
            throw new InvalidDataException("Explicit native broker scope, certificate and listener addresses are required");
        var managementAddress = managementUri.IdnHost == "localhost"
            ? IPAddress.Loopback
            : IPAddress.Parse(managementUri.IdnHost.Trim('[', ']'));

        StorageSecurity.Verify(root, true);
        foreach (string file in new[] { "api-config.json", "network-access.v1.json", "bindings.json" })
            StorageSecurity.Verify(Path.Combine(root, file), true);
        // Validate key custody now. No signing takes place until a request
        // passes both the existing machine and user authorization checks.
        using (OpenGrantSigner(settings.GrantSigningCertificateSha256, DateTimeOffset.UtcNow)) { }
        X509Certificate2? certificate = null, clientRoot = null;
        NetworkAccessStore? access = null;
        NetworkGrantAuthority? authority = null;
        ManagedNativeApi? broker = null;
        try
        {
            certificate = CommercialControl.ManagementCertificate(settings.Channel.ServerCertificateSha256);
            clientRoot = settings.Channel.Certificate(StoreName.Root, settings.Channel.ClientRootSha256, privateKey: false);
            access = new NetworkAccessStore(root, settings.Organization);
            authority = new NetworkGrantAuthority(root, access, settings.Organization,
                now => OpenGrantSigner(settings.GrantSigningCertificateSha256, now));
            broker = new ManagedNativeApi(settings.Channel, settings.Organization, settings.Hub,
                handle => OperatingSystem.IsWindows() &&
                    EngineProvisionApi.VerifyNativeBrokerGateway(store, settings.Channel, settings.Organization, settings.Hub, handle));
            return new(settings, userAddress, machineAddress, managementAddress, managementUri, certificate, clientRoot, access, authority, broker);
        }
        catch
        {
            broker?.Dispose();
            authority?.Dispose();
            access?.Dispose();
            clientRoot?.Dispose();
            certificate?.Dispose();
            throw;
        }
    }

    internal bool CanSignPasswordGrant(string organization, string? hub = null) =>
        settings.Organization == organization && (hub is null || settings.Hub == hub);

    internal SignedNetworkGrant IssuePasswordGrant(PasswordNetworkGrant grant, DateTimeOffset now)
    {
        if (!CanSignPasswordGrant(grant.Organization, grant.Hub)) throw new MachineAuthorizationDeniedException();
        return authority.IssuePasswordL3(grant, now);
    }

    internal string ReadPasswordGrantPublicKey(string organization, DateTimeOffset now)
    {
        if (!CanSignPasswordGrant(organization)) throw new MachineAuthorizationDeniedException();
        return authority.NativePublicKey(now);
    }

    internal static NetworkGrantSigningIdentity OpenGrantSigner(string pin, DateTimeOffset now)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates.Cast<X509Certificate2>().ToArray();
        try
        {
            var certificate = certificates.SingleOrDefault(item => item.GetCertHashString(HashAlgorithmName.SHA256)
                .Equals(pin, StringComparison.OrdinalIgnoreCase));
            if (certificate is null || now < certificate.NotBefore.ToUniversalTime() || now >= certificate.NotAfter.ToUniversalTime())
                throw new InvalidDataException("Native grant signing certificate unavailable");
            var key = certificate.GetECDsaPrivateKey();
            if (key is null) throw new InvalidDataException("Native grant signing requires a P-256 machine key");
            try
            {
                if (key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
                    throw new InvalidDataException("Native grant signing requires a P-256 machine key");
                return new(key, key);
            }
            catch { key.Dispose(); throw; }
        }
        finally { foreach (var certificate in certificates) certificate.Dispose(); }
    }

    internal void Configure(WebApplicationBuilder builder)
    {
        builder.Services.AddAuthentication().AddNegotiate();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(managementAddress, managementUri.Port, listener =>
            {
                if (managementUri.Scheme == "https") listener.UseHttps();
            });
            options.Listen(userAddress, settings.UserListenPort, listener =>
            {
                listener.Protocols = HttpProtocols.Http1;
                listener.UseHttps(https =>
                {
                    https.ServerCertificate = certificate;
                    https.SslProtocols = SslProtocols.Tls13;
                });
            });
            settings.Channel.Configure(options, certificate, clientRoot, machineAddress);
        });
    }

    internal void Bind(WebApplication app)
    {
        app.Lifetime.ApplicationStopped.Register(Dispose);
        app.Use(async (context, next) =>
        {
            bool user = context.Connection.LocalPort == settings.UserListenPort;
            bool machine = settings.Channel.IsListener(context);
            bool userEndpoint = context.Request.Path == ManagedNativeApi.CapabilitiesPath || context.Request.Path == ManagedNativeApi.UserPath;
            bool machineEndpoint = context.Request.Path == "/native/v1/stage" || context.Request.Path == "/native/v1/confirm" ||
                context.Request.Path == "/native/v1/renew" || context.Request.Path == "/native/v1/close";
            if (!user && !machine && !userEndpoint && !machineEndpoint)
            {
                await next(context);
                return;
            }
            context.Response.Headers.CacheControl = "no-store";
            if (!context.Request.IsHttps || (user && !userEndpoint) || (machine && !machineEndpoint) || (!user && !machine) ||
                !string.Equals(context.Request.Host.Host, settings.Channel.ServerName, StringComparison.OrdinalIgnoreCase))
            {
                context.Response.StatusCode = 404;
                return;
            }
            string correlation = Guid.NewGuid().ToString("N");
            if (user) await broker.HandleUser(context, authority, Audit, correlation, TimeProvider.System);
            else await broker.HandleMachine(context, authority, Audit, correlation, TimeProvider.System);
        });
    }

    private bool Audit(Principal? actor, string action, string target, string result, string correlation)
    {
        if (!OperatingSystem.IsWindows()) return false;
        lock (auditGate)
        {
            try
            {
                StorageSecurity.Verify(Path.GetDirectoryName(auditPath)!, true);
                if (File.Exists(auditPath)) StorageSecurity.Verify(auditPath, true);
                using var audit = new FileInfo(auditPath).Create(FileMode.OpenOrCreate, FileSystemRights.FullControl,
                    FileShare.Read, 4096, FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity());
                byte[] row = JsonSerializer.SerializeToUtf8Bytes(new { at = DateTimeOffset.UtcNow, actor, action, target, result, correlation });
                if (audit.Length + row.Length + 1 > 16 * 1024 * 1024) return false;
                audit.Seek(0, SeekOrigin.End);
                audit.Write(row);
                audit.WriteByte(10);
                audit.Flush(true);
                return true;
            }
            catch (Exception error) when (CommercialPolicyAuthoringApi.ProtectionStorageFailure(error)) { return false; }
        }
    }

    public void Dispose()
    {
        broker.Dispose();
        authority.Dispose();
        access.Dispose();
        clientRoot.Dispose();
        certificate.Dispose();
    }
}
