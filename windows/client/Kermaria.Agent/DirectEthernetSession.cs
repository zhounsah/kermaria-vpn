using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

internal static class DirectEthernetSession
{
    static readonly SslApplicationProtocol Protocol = new("kermaria/4");

    internal static async Task<DirectServerIdentity> ReviewAsync(DirectEthernetConnection request, CancellationToken stop)
    {
        request.Validate(connecting: false);
        using var tls = await OpenAsync(request, stop);
        using var leaf = new X509Certificate2(tls.RemoteCertificate!);
        return new(request.Server, request.Port, leaf.GetNameInfo(X509NameType.SimpleName, false),
            leaf.GetCertHashString(HashAlgorithmName.SHA256));
    }

    internal static async Task RunAsync(DirectEthernetConnection request, DirectoryCredential credentials, Action<bool> ready,
        Action<string?> transportStatus, Action<QuicAdmissionV3Lab> admitted, CancellationToken stop)
    {
        request.Validate(connecting: true);
        var tls = await OpenAsync(request, stop);
        DirectTransport transport;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(10));
            var admission = await DirectoryAdmissionV4.AdmitAsync(tls, null, request.Hub, 2, credentials, deadline.Token);
            transport = new DirectTransport(tls, admission);
        }
        catch { await tls.DisposeAsync(); throw; }

        await using (transport)
        {
            stop.ThrowIfCancellationRequested();
            var tap = SelectTap(TapWindows6NativeDevice.Discover(), request.Adapter, transport.Admission.Mac.Span);
            admitted(transport.Admission);
            await ActiveEthernetSession.RunDirectTapAsync(request.Hub, tap, transport, ready, transportStatus, stop);
        }
    }

    internal static TapWindows6Binding SelectTap(IEnumerable<TapWindows6NativeDevice.Adapter> cards, Guid? requested, ReadOnlySpan<byte> authorizedMac)
    {
        string mac = Convert.ToHexString(authorizedMac);
        var eligible = cards.Where(card => requested is null || card.InterfaceGuid == requested).ToArray();
        if (eligible.Length == 0) throw new InvalidDataException("Carte TAP VPN introuvable.");

        var matches = eligible.Where(card => string.Equals(card.Binding.MacHex, mac, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (matches.Length == 0)
            throw new AuthenticationException("Aucune carte TAP sélectionnée ne correspond au droit Ethernet du serveur.");
        if (matches.Length > 1)
            throw new InvalidDataException("Plusieurs cartes TAP correspondent au droit Ethernet. Choisissez la carte en mode avancé.");
        return matches[0].Binding;
    }

    private static bool ValidAddress(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        return bytes.Length == 4 && bytes[0] is > 0 and < 224 && bytes[0] != 127 &&
            !(bytes[0] == 169 && bytes[1] == 254) && !(bytes[0] == 198 && bytes[1] is 18 or 19);
    }

    private static X509ChainPolicy PublicServerPolicy()
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.System,
            RevocationMode = X509RevocationMode.Online,
            RevocationFlag = X509RevocationFlag.ExcludeRoot,
            VerificationFlags = X509VerificationFlags.NoFlag,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(3),
            DisableCertificateDownloads = true
        };
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return policy;
    }

    internal static bool AcceptCertificate(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors, string? pin)
    {
        // Reject leaf-only chains, including self-signed certificates. Private
        // roots must already be provisioned by a trusted Windows administrator.
        if (errors != SslPolicyErrors.None || certificate is null || chain is null || chain.ChainElements.Count < 2)
            return false;
        return pin is null || CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(certificate.GetRawCertData()), Convert.FromHexString(pin));
    }

    private static async Task<SslStream> OpenAsync(DirectEthernetConnection request, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        var token = deadline.Token;
        var tapIds = TapWindows6NativeDevice.Discover().Select(adapter => adapter.InterfaceGuid).ToHashSet();
        if (tapIds.Count == 0 || request.Adapter is { } requested && !tapIds.Contains(requested))
            throw new InvalidDataException("Carte TAP VPN introuvable.");
        var interfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Where(nic => nic.OperationalStatus == OperationalStatus.Up && nic.Supports(NetworkInterfaceComponent.IPv4) &&
                nic.NetworkInterfaceType is not (NetworkInterfaceType.Tunnel or NetworkInterfaceType.Loopback) &&
                Guid.TryParse(nic.Id, out var id) && !tapIds.Contains(id))
            .ToArray();
        var selected = request.TransportInterface is { } transportId
            ? interfaces.SingleOrDefault(nic => Guid.Parse(nic.Id) == transportId)
                ?? throw new InvalidDataException("L’interface de transport sélectionnée est indisponible.")
            : null;
        int? selectedIndex = selected?.GetIPProperties().GetIPv4Properties()?.Index;
        if (selected is not null && selectedIndex is not > 0)
            throw new InvalidDataException("L’interface de transport sélectionnée ne dispose pas d’IPv4.");
        var addresses = await Dns.GetHostAddressesAsync(request.Server, AddressFamily.InterNetwork, token);
        if (addresses.Length > 32) throw new InvalidDataException("Trop d’adresses pour le serveur.");
        SocketException? last = null;
        foreach (var remote in addresses.Where(ValidAddress).Distinct())
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            SslStream? tls = null;
            bool transferred = false;
            try
            {
                // The UDP route lookup transmits no datagram.
                using var route = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                var endpoint = new IPEndPoint(remote, request.Port);
                if (selectedIndex is { } index)
                    ManagedNativeNetwork.BindSocketToInterface(route, (uint)index);
                route.Connect(endpoint);
                var source = ((IPEndPoint)route.LocalEndPoint!).Address;
                if (!ValidAddress(source) || source.Equals(remote))
                    throw new InvalidDataException("L’interface de transport n’a pas d’adresse IPv4 utilisable.");
                // Bind both interface and address so a later DHCP default route
                // on TAP cannot redirect this TLS socket into its own tunnel.
                if (selectedIndex is { } explicitIndex)
                {
                    if (!selected!.GetIPProperties().UnicastAddresses.Any(address => address.Address.Equals(source)))
                        throw new InvalidDataException("Windows a choisi une adresse hors de l’interface de transport sélectionnée.");
                    ManagedNativeNetwork.BindSocketToInterface(socket, (uint)explicitIndex);
                }
                else
                {
                    if (ManagedNativeNetwork.GetBestRoute(ManagedNativeNetwork.Number(remote),
                            ManagedNativeNetwork.Number(source), out var selectedRoute) != 0 ||
                        !interfaces.Any(nic => nic.GetIPProperties().GetIPv4Properties()?.Index == selectedRoute.InterfaceIndex &&
                            nic.GetIPProperties().UnicastAddresses.Any(address => address.Address.Equals(source))))
                        throw new InvalidDataException("Aucune interface de transport distincte des cartes TAP.");
                    ManagedNativeNetwork.BindSocketToRoute(socket, selectedRoute.InterfaceIndex, source, remote);
                }
                socket.Bind(new IPEndPoint(source, 0));
                await socket.ConnectAsync(endpoint, token);
                tls = new SslStream(new NetworkStream(socket, ownsSocket: true));
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = request.Server,
                    EnabledSslProtocols = SslProtocols.Tls13,
                    AllowTlsResume = false,
                    ApplicationProtocols = [Protocol],
                    CertificateChainPolicy = PublicServerPolicy(),
                    RemoteCertificateValidationCallback = (_, cert, chain, errors) =>
                        AcceptCertificate(cert, chain, errors, request.CertificateSha256)
                }, token);
                if (tls.SslProtocol != SslProtocols.Tls13 || tls.NegotiatedApplicationProtocol != Protocol || tls.RemoteCertificate is null)
                    throw new AuthenticationException("Le serveur ne prend pas en charge l’accès Kermaria par compte.");
                transferred = true;
                return tls;
            }
            catch (SocketException e) when (tls is null && !token.IsCancellationRequested) { last = e; }
            finally
            {
                if (!transferred)
                {
                    if (tls is not null) await tls.DisposeAsync();
                    socket.Dispose();
                }
            }
        }
        throw new IOException("Serveur VPN inaccessible en IPv4.", last);
    }

    private sealed class DirectTransport : IActiveTransport, IPeriodicRevocationTransport
    {
        readonly QuicFrameLifetimeLab frames;
        readonly X509Certificate2 server;
        internal DirectTransport(SslStream stream, QuicAdmissionV3Lab admission)
        {
            frames = new(stream, () => ValueTask.CompletedTask, stream.DisposeAsync);
            server = new X509Certificate2(stream.RemoteCertificate!);
            Admission = admission;
        }
        public string Kind => "tls_tcp";
        public QuicAdmissionV3Lab Admission { get; }
        public void CheckRevocation()
        {
            using var chain = new X509Chain(useMachineContext: true) { ChainPolicy = PublicServerPolicy() };
            if (!chain.Build(server) || chain.ChainElements.Count < 2)
                throw new AuthenticationException("Le certificat du serveur ou sa révocation n’est plus vérifiable.");
        }
        public Task RevalidateAsync(CancellationToken stop) => Task.Run(CheckRevocation, stop);
        public async ValueTask<byte[]?> ReadAsync(CancellationToken stop) => await frames.ReadAsync(stop);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) => frames.WriteAsync(frame, stop);
        public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> batch, CancellationToken stop) => frames.WriteBatchAsync(batch, stop);
        public async ValueTask DisposeAsync()
        {
            try { await frames.DisposeAsync(); }
            finally { server.Dispose(); }
        }
    }
}
