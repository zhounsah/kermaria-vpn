using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.DependencyInjection;

internal static class CommercialManagementListener
{
    internal static void ExcludeReservedStatusPort(IServiceCollection services, Uri managementUri,
        Func<int?> readReservedPort)
    {
        if (!managementUri.IsLoopback || managementUri.Port != 0) return;
        if (readReservedPort() is not int reservedPort) return;
        services.Configure<SocketTransportOptions>(options =>
        {
            var bind = options.CreateBoundListenSocket;
            options.CreateBoundListenSocket = endpoint => BindExcludingPort(endpoint, reservedPort, bind);
        });
    }

    private static Socket BindExcludingPort(EndPoint endpoint, int reservedPort, Func<EndPoint, Socket> bind)
    {
        if (endpoint is not IPEndPoint { Port: 0 } ip || !IPAddress.IsLoopback(ip.Address))
            return bind(endpoint);

        var first = bind(endpoint);
        if (first.LocalEndPoint is IPEndPoint selected && selected.Port != reservedPort)
            return first;

        // Keep the rejected endpoint bound until the OS has selected and bound
        // another one. Kestrel keeps the returned socket and calls Listen on it.
        using (first)
        {
            var replacement = bind(endpoint);
            if (replacement.LocalEndPoint is IPEndPoint next && next.Port != reservedPort)
                return replacement;
            replacement.Dispose();
            throw new InvalidOperationException("The dynamic management listener could not avoid the engine status port.");
        }
    }
}
