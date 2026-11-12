using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal sealed class ManagedNativeControlClient : IDisposable
{
    private readonly ManagedNativeTemplate template;
    private readonly ManagedNativeSettings settings;
    private readonly WindowsIdentity identity;
    private readonly Guid machine;
    private readonly string sid;
    private readonly X509Certificate2 root, certificate;
    private readonly CandidateVpnRevocation revocation;
    private readonly HttpClient kerberos;
    private HttpClient? physical;
    private Uri? nativeOrigin;
    private readonly Uri kerberosOrigin;
    internal string Subject => sid;
    internal Guid Machine => machine;
    internal ManagedNativeSettings Settings => settings;
    internal ManagedNativeControlClient(ManagedNativeTemplate template, WindowsIdentity identity)
    {
        if (!WindowsIdentity.GetCurrent().IsSystem || identity.IsSystem || !identity.IsAuthenticated || identity.User is null || !ManagedNativeContract.Sid(identity.User.Value))
            throw new AuthenticationException("SYSTEM et identité utilisateur Windows explicite requis");
        this.template = template; this.identity = identity; sid = identity.User.Value;
        settings = ManagedNativeTrust.Load(template.Base); machine = NativeClientProfiles.MachineId();
        kerberosOrigin = ManagedNativeTrust.KerberosOrigin(template.Base, settings.ClientId);
        root = LabServiceCertificates.Find(StoreName.Root, Convert.FromHexString(template.Base.RootSha256), false);
        certificate = LabServiceCertificates.Find(StoreName.My, Convert.FromHexString(template.Base.ClientSha256), true);
        try
        {
            revocation = CandidateVpnRevocation.Load(template.Base) ?? throw new AuthenticationException("Révocation fraîche requise");
            var handler = new HttpClientHandler { UseDefaultCredentials = true, AllowAutoRedirect = false, UseProxy = false,
                SslProtocols = SslProtocols.Tls13, CheckCertificateRevocationList = true, ClientCertificateOptions = ClientCertificateOption.Manual };
            handler.ServerCertificateCustomValidationCallback = (_, server, _, errors) => ValidateTls(server, errors);
            kerberos = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 131072 };
            kerberos.DefaultRequestHeaders.Add("X-KVPN-Client", "1");
        }
        catch { certificate.Dispose(); root.Dispose(); throw; }
    }
    private bool ValidateTls(X509Certificate2? server, SslPolicyErrors errors)
    {
        if (errors != SslPolicyErrors.None || server is null) return false;
        QuicTransportActive.ValidateCertificate(server, root, "1.3.6.1.5.5.7.3.1");
        revocation.CheckAsync(certificate, server, root, CancellationToken.None).GetAwaiter().GetResult();
        return true;
    }
    internal async Task<Uri> CapabilitiesAsync(CancellationToken stop)
    {
        var envelope = await KerberosAsync<ManagedNativeEnvelope>(HttpMethod.Get,
            "api/v1/client/native-capabilities?clientId=" + Uri.EscapeDataString(settings.ClientId), null, stop);
        var value = ManagedNativeContract.Verify<ManagedNativeCapabilities>(envelope, settings.PublicKey);
        ManagedNativeContract.Lifetime(value.NotBefore, value.ExpiresAt, DateTimeOffset.UtcNow, TimeSpan.FromMinutes(3));
        ManagedNativeTrust.Identity(value.Organization, value.ClientId, value.MachineId, value.SubjectSid, value.ClientCertificateSha256, value.Hub, template, settings, machine, sid);
        if (value.Schema != ManagedNativeContract.CapabilitiesSchema || value.Mode != ManagedNativeContract.Mode || !value.Ready ||
            value.Protocols is null || !value.Protocols.Contains(template.Protocol, StringComparer.Ordinal) || value.Protocols.Any(p => !ManagedNativeContract.Protocol(p)))
            throw new AuthenticationException("Passerelle native non disponible pour le protocole demandé");
        nativeOrigin = ManagedNativeContract.Origin(value.Origin, template.Base.ServerName);
        if (nativeOrigin.Port != 5093) throw new AuthenticationException("Port de contrôle natif non autorisé");
        var endpoint = ManagedNativeContract.Address(template.Base.TransportRemoteIp);
        var source = ManagedNativeNetwork.PhysicalSource(endpoint);
        physical = NativeHttp(nativeOrigin, source, endpoint);
        return nativeOrigin;
    }
    internal ManagedNativeStageRequest Request(Guid? lease = null) => new(settings.ClientId, template.Id, template.Protocol, machine, template.Base.DnsServers ?? [], Guid.NewGuid(), lease);
    internal async Task<(ManagedNativeEnvelope Envelope, ManagedNativeUserAuthorization Value)> AuthorizeAsync(ManagedNativeStageRequest request, CancellationToken stop)
    {
        var envelope = await KerberosAsync<ManagedNativeEnvelope>(HttpMethod.Post, "api/v1/client/native-user-authorization", request, stop);
        var value = ManagedNativeContract.Verify<ManagedNativeUserAuthorization>(envelope, settings.PublicKey);
        ManagedNativeTrust.User(value, request, template, settings, machine, sid);
        return (envelope, value);
    }
    private Task<T> KerberosAsync<T>(HttpMethod method, string relative, object? body, CancellationToken stop)
        => WindowsIdentity.RunImpersonatedAsync(identity.AccessToken, async () =>
        {
            if (WindowsIdentity.GetCurrent().User?.Value != sid) throw new AuthenticationException("Identité Kerberos modifiée");
            using var request = new HttpRequestMessage(method, new Uri(kerberosOrigin, relative));
            if (body is not null) request.Content = JsonContent.Create(body, options: ManagedNativeContract.Json);
            using var response = await kerberos.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, stop);
            response.EnsureSuccessStatusCode();
            if (!response.Headers.TryGetValues("X-KVPN-Authentication", out var methods) || methods.SingleOrDefault() != "Kerberos")
                throw new AuthenticationException("Kerberos non confirmé ; repli NTLM refusé");
            return await Read<T>(response, stop);
        });
    internal Task<ManagedNativeStageReply> StageAsync(ManagedNativeOpenRequest request, CancellationToken stop)
        => Post<ManagedNativeStageReply>(physical!, "native/v1/stage", request, stop);
    internal async Task<ManagedNativeEnvelope> ConfirmAsync(ManagedNativeConfirmRequest request, string peer, uint interfaceIndex, CancellationToken stop)
    {
        if(interfaceIndex==0)throw new AuthenticationException("Interface de confirmation native absente");
        using var native = NativeHttp(nativeOrigin!, ManagedNativeContract.Address(request.ClientIp), ManagedNativeContract.Address(peer),interfaceIndex);
        return await Post<ManagedNativeEnvelope>(native, "native/v1/confirm", request, stop);
    }
    internal Task<ManagedNativeEnvelope> RenewAsync(ManagedNativeLeaseRequest request, CancellationToken stop)
        => Post<ManagedNativeEnvelope>(physical!, "native/v1/renew", request, stop);
    internal async Task CloseAsync(ManagedNativeLeaseRequest request, CancellationToken stop)
    {
        RequireSystem();
        using var message = new HttpRequestMessage(HttpMethod.Post, new Uri(nativeOrigin!, "native/v1/close"))
        { Content = JsonContent.Create(request, options: ManagedNativeContract.Json) };
        using var response = await physical!.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, stop);
        response.EnsureSuccessStatusCode();
    }
    private async Task<T> Post<T>(HttpClient client, string path, object body, CancellationToken stop)
    {
        RequireSystem();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(nativeOrigin!, path))
        { Content = JsonContent.Create(body, options: ManagedNativeContract.Json) };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, stop);
        response.EnsureSuccessStatusCode(); return await Read<T>(response, stop);
    }
    private static void RequireSystem()
    {
        using var current = WindowsIdentity.GetCurrent();
        using var impersonation = WindowsIdentity.GetCurrent(true);
        if (!current.IsSystem || impersonation is not null)
            throw new AuthenticationException("mTLS natif réservé au processus SYSTEM sans impersonation");
    }
    private HttpClient NativeHttp(Uri origin, IPAddress source, IPAddress destination, uint? interfaceIndex = null)
    {
        RequireSystem();
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(10),
            SslOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.Online, ClientCertificates = new X509CertificateCollection { certificate },
                RemoteCertificateValidationCallback = (_, server, _, errors) =>
                { if (server is null) return false; using var copy = new X509Certificate2(server); return ValidateTls(copy, errors); } } };
        handler.ConnectCallback = async (context, token) =>
        {
            RequireSystem();
            if (!context.DnsEndPoint.Host.Equals(origin.IdnHost, StringComparison.OrdinalIgnoreCase) || context.DnsEndPoint.Port != origin.Port)
                throw new AuthenticationException("Destination de contrôle native modifiée");
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try {
                if(interfaceIndex is { } index) BindNativeInterface(socket,index,source,destination);
                socket.Bind(new IPEndPoint(source, 0)); await socket.ConnectAsync(new IPEndPoint(destination, origin.Port), token); return new NetworkStream(socket, ownsSocket: true);
            }
            catch { socket.Dispose(); throw; }
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 131072 };
    }
    internal static void BindNativeInterface(Socket socket,uint index,IPAddress source,IPAddress destination)
    {
        if(index==0 || ManagedNativeNetwork.GetBestRoute(ManagedNativeNetwork.Number(destination),ManagedNativeNetwork.Number(source),out var route)!=0 || route.InterfaceIndex!=index)
            throw new AuthenticationException("Confirmation mTLS dirigée hors interface native");
        socket.SetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31 /* IP_UNICAST_IF, ws2ipdef.h */,IPAddress.HostToNetworkOrder(checked((int)index)));
        // setsockopt takes network byte order; getsockopt returns host byte order.
        if(socket.GetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31) is not int actual || actual!=index)
            throw new AuthenticationException("Liaison Winsock native non confirmée");
    }
    private static async Task<T> Read<T>(HttpResponseMessage response, CancellationToken stop)
    {
        if (response.Content.Headers.ContentLength > 131072) throw new InvalidDataException("Message natif trop grand");
        byte[] buffer = new byte[131073]; int length = 0;
        try
        {
            using var stream = await response.Content.ReadAsStreamAsync(stop);
            while (length < buffer.Length) { int count = await stream.ReadAsync(buffer.AsMemory(length), stop); if (count == 0) break; length += count; }
            if (length > 131072) throw new InvalidDataException("Message natif trop grand");
            return ManagedNativeContract.Read<T>(buffer.AsSpan(0, length));
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }
    public void Dispose() { physical?.Dispose(); kerberos.Dispose(); certificate.Dispose(); root.Dispose(); }
}
