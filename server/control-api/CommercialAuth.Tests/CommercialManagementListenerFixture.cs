using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Options;

internal static class CommercialManagementListenerFixture
{
    internal static void Run()
    {
        static Socket Bound(EndPoint endpoint)
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try { socket.Bind(endpoint); return socket; }
            catch { socket.Dispose(); throw; }
        }
        static Func<EndPoint, Socket> Configure(string url, Func<int?> readPort, Func<EndPoint, Socket> original)
        {
            var services = new ServiceCollection();
            services.Configure<SocketTransportOptions>(options => options.CreateBoundListenSocket = original);
            CommercialManagementListener.ExcludeReservedStatusPort(services, new Uri(url), readPort);
            using var provider = services.BuildServiceProvider();
            return provider.GetRequiredService<IOptions<SocketTransportOptions>>().Value.CreateBoundListenSocket;
        }

        var dynamicEndpoint = new IPEndPoint(IPAddress.Loopback, 0);
        using var collision = Bound(dynamicEndpoint);
        int statusPort = ((IPEndPoint)collision.LocalEndPoint!).Port;
        int calls = 0;
        Socket? selected = null;
        Func<EndPoint, Socket> scriptedBind = endpoint =>
        {
            if (++calls == 1) return collision;
            if (collision.SafeHandle.IsClosed) throw new Exception("Le port exclu a été libéré avant la seconde liaison.");
            return selected = Bound(endpoint);
        };
        var dynamicBind = Configure("http://127.0.0.1:0", () => statusPort, scriptedBind);
        using var result = dynamicBind(dynamicEndpoint);
        if (calls != 2 || !ReferenceEquals(result, selected) || !result.IsBound ||
            ((IPEndPoint)result.LocalEndPoint!).Port == statusPort || !collision.SafeHandle.IsClosed)
            throw new Exception("La fabrique n’a pas transmis la seconde socket liée inchangée.");
        using var status = Bound(new IPEndPoint(IPAddress.Loopback, statusPort));

        var explicitBind = Configure("http://127.0.0.1:44555",
            () => throw new Exception("Une URL explicite ne doit pas lire le port moteur."), scriptedBind);
        var emptyInstallBind = Configure("http://127.0.0.1:0", () => null, scriptedBind);
        if (!ReferenceEquals(explicitBind, scriptedBind) || !ReferenceEquals(emptyInstallBind, scriptedBind))
            throw new Exception("La fabrique existante a changé pour une URL explicite ou une installation vierge.");

        Console.WriteLine("PASS gestion : collision volontaire, deuxième socket liée conservée, port moteur libéré, URL explicite et installation vierge préservées.");
    }
}
