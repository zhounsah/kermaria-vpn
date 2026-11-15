using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;

namespace Kermaria.Agent;

// Profile accepts a fixed IPv4 address only; no discovery or credentials.
internal sealed record ActiveHttpProxy(string Address, ushort Port)
{
    internal static HttpConnectProxy? ForProfile(ActiveHttpProxy? configured, IPAddress local, IPAddress peer)
    {
        var proxy = Parse(configured);
        if (proxy is not null && (proxy.Endpoint.Address.Equals(local) || proxy.Endpoint.Address.Equals(peer)))
            throw new InvalidDataException("Le proxy recouvre une adresse du tunnel VPN");
        return proxy;
    }

    internal static HttpConnectProxy? Parse(ActiveHttpProxy? configured)
    {
        if (configured is null) return null;
        if (configured.Port == 0 || !IPAddress.TryParse(configured.Address, out var address) ||
            address.AddressFamily != AddressFamily.InterNetwork || address.Equals(IPAddress.Any) ||
            address.Equals(IPAddress.Broadcast) || IPAddress.IsLoopback(address) || address.GetAddressBytes()[0] >= 224)
            throw new InvalidDataException("Proxy HTTP IPv4 invalide");
        return new HttpConnectProxy(new IPEndPoint(address, configured.Port));
    }
}

// Explicit, unauthenticated proxy only. No system proxy discovery or credential handling.
internal sealed record HttpConnectProxy(IPEndPoint Endpoint);

internal static class HttpConnectTunnel
{
    internal const int MaximumHeaderBytes = 8192;

    internal static async Task EstablishAsync(Stream stream, IPEndPoint target, TimeSpan timeout, CancellationToken stop)
    {
        if (target.Address.AddressFamily != AddressFamily.InterNetwork || target.Port is < 1 or > 65535 || timeout <= TimeSpan.Zero)
            throw new ArgumentException("Cible CONNECT invalide");
        string authority = $"{target.Address}:{target.Port}";
        byte[] request = Encoding.ASCII.GetBytes($"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(timeout);
        try
        {
            await stream.WriteAsync(request, deadline.Token).ConfigureAwait(false);
            var header = new byte[MaximumHeaderBytes];
            int count = 0;
            while (count < header.Length)
            {
                int n = await stream.ReadAsync(header.AsMemory(count, 1), deadline.Token).ConfigureAwait(false);
                if (n == 0) throw new IOException("Réponse CONNECT incomplète");
                count += n;
                if (count >= 4 && header.AsSpan(count - 4, 4).SequenceEqual("\r\n\r\n"u8)) break;
            }
            if (count < 4 || !header.AsSpan(count - 4, 4).SequenceEqual("\r\n\r\n"u8))
                throw new InvalidDataException("En-têtes CONNECT trop volumineux");
            for (int i = 0; i < count; i++)
                if ((header[i] < 32 && header[i] is not (9 or 10 or 13)) || header[i] >= 127)
                    throw new InvalidDataException("En-têtes CONNECT invalides");
            string[] lines = Encoding.ASCII.GetString(header, 0, count - 4).Split(new[] { "\r\n" }, StringSplitOptions.None);
            string status = lines[0];
            if (status.Length < 12 || !(status.StartsWith("HTTP/1.1 ", StringComparison.Ordinal) || status.StartsWith("HTTP/1.0 ", StringComparison.Ordinal)) ||
                !char.IsAsciiDigit(status[9]) || !char.IsAsciiDigit(status[10]) || !char.IsAsciiDigit(status[11]) ||
                (status.Length > 12 && status[12] != ' ') || status.Contains('\r') || status.Contains('\n') ||
                lines.Skip(1).Any(line => line.Length == 0 || line[0] is ' ' or '\t' || !ValidHeader(line)))
                throw new InvalidDataException("Réponse CONNECT mal formée");
            int code = (status[9] - '0') * 100 + (status[10] - '0') * 10 + status[11] - '0';
            if (code == 407) throw new AuthenticationException("Proxy HTTP : authentification requise (407), non prise en charge");
            if (code != 200) throw new AuthenticationException($"Proxy HTTP : CONNECT refusé ({code})");
        }
        catch (OperationCanceledException e) when (!stop.IsCancellationRequested)
        { throw new TimeoutException("Délai CONNECT dépassé", e); }
    }

    private static bool ValidHeader(string line)
    {
        int colon = line.IndexOf(':');
        return colon > 0 && line.AsSpan(0, colon).ToString().All(c => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c)) &&
            !line.AsSpan(colon + 1).Contains('\r') && !line.AsSpan(colon + 1).Contains('\n');
    }
}
