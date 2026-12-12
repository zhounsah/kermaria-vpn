using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal sealed record ConsoleCredentials(string Username, byte[] ProtectedPassword);

internal static class ClientOperatorCli
{
    // The production transport retains LocalServicePipe's service identity and caller checks.
    internal static Task<string> Exchange(Func<string, string> request, CancellationToken stop) =>
        LocalServicePipe.Exchange(ServiceNames.Supervisor, ServiceNames.ControlPipe, request, stop);

    internal static async Task<int> Run(string[] args, Func<Func<string, string>, CancellationToken, Task<string>> exchange,
        Func<ConsoleCredentials> readCredentials, TextWriter output, TextWriter error)
    {
        try
        {
            if (args.Length == 0) return await Usage(error);
            string command = args[0];
            string? id = null;
            int? layer = null;
            Guid? adapter = null;
            if (command == "on")
            {
                if (args.Length < 2) return await Usage(error);
                id = args[1];
                for (int i = 2; i < args.Length; i += 2)
                {
                    if (i + 1 >= args.Length) return await Usage(error);
                    if (args[i] == "--layer" && layer is null && args[i + 1] is "2" or "3")
                        layer = args[i + 1] == "2" ? 2 : 3;
                    else if (args[i] == "--adapter" && adapter is null && Guid.TryParse(args[i + 1], out var parsed) && parsed != Guid.Empty)
                        adapter = parsed;
                    else return await Usage(error);
                }
                if (id.Length is < 1 or > 64 || !id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ||
                    (layer == 2) != (adapter is not null)) return await Usage(error);
                // Validate before contacting the service; never print an invalid argument.
                _ = ActiveProtocol.Request("Connect", new string('A', 64), id, layer: layer, ethernetAdapter: adapter);
            }
            else if (args.Length != 1 || command is not ("status" or "profiles" or "adapters" or "off" or "diagnostics"))
                return await Usage(error);

            async Task<Response> Send(string operation, string? profile = null, string? protocol = null,
                int? selectedLayer = null, Guid? selectedAdapter = null, string? hash = null, ConsoleCredentials? credentials = null)
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(operation is "Connect" or "Disconnect" ? 75 : 10));
                string json = await exchange(challenge => ActiveProtocol.Request(operation, challenge, profile, protocol,
                    layer: selectedLayer, username: credentials?.Username, protectedPassword: credentials?.ProtectedPassword,
                    ethernetAdapter: selectedAdapter, expectedProfileHash: hash), timeout.Token);
                return ActiveProtocol.Parse(json, operation);
            }
            async Task<int> WriteResponse(Response reply, object value)
            {
                await output.WriteLineAsync(JsonSerializer.Serialize(value));
                return reply.Result == "accepted" ? 0 : 3;
            }

            if (command == "status")
            {
                var reply = await Send("Status");
                return await WriteResponse(reply, new { reply.Result, reply.State, reply.Transport, reply.ConnectedAt });
            }
            if (command == "profiles")
            {
                var reply = await Send("ListProfiles");
                return await WriteResponse(reply, new { reply.Result, reply.State, reply.Profiles });
            }
            if (command == "adapters")
            {
                var reply = await Send("EthernetAdapters");
                return await WriteResponse(reply, new { reply.Result, reply.State,
                    Adapters = reply.EthernetAdapters?.Select(a => new { a.InterfaceGuid, a.InterfaceIndex }) });
            }
            if (command == "off")
            {
                var reply = await Send("Disconnect");
                return await WriteResponse(reply, new { reply.Result, reply.State });
            }
            if (command == "diagnostics")
            {
                var info = await Send("ClientInfo");
                if (info.Result != "accepted") return await WriteResponse(info, new { info.Result, info.State });
                var session = await Send("SessionStatus");
                if (session.Result != "accepted") return await WriteResponse(session, new { session.Result, session.State });
                var health = info.Info?.ServicesHealth;
                var observation = session.Session?.Observation;
                return await WriteResponse(session, new {
                    session.Result, ClientState = info.State, SessionState = session.State,
                    Health = health is null ? null : new { health.ObservedAt, health.TunnelState, health.DataPlaneState,
                        Services = health.Services.Select(s => new { s.Name, s.ScmState, s.IpcResponsive }) },
                    Observation = observation is null ? null : new { observation.Protocol, observation.Transport,
                        observation.TxBytes, observation.RxBytes, observation.LastHandshake }
                });
            }

            // Read the same profile snapshot as the graphical client and bind the
            // Connect request to it; the service remains responsible for authorization.
            var client = await Send("ClientInfo");
            if (client.Result != "accepted") return await WriteResponse(client, new { client.Result, client.State });
            var profileInfo = client.Info!.Profiles.SingleOrDefault(p => p.Id == id);
            if (profileInfo is null)
            {
                await error.WriteLineAsync("Profil indisponible ; consulter la liste des profils.");
                return 3;
            }
            bool managed = client.ManagedAdapters is not null;
            bool commercial = !managed && profileInfo.Protocol == VpnProtocols.Kermaria &&
                profileInfo.Authentication is "DirectoryPassword" or "CommercialCertificate";
            if (commercial && (layer is null || !ActiveProtocol.ValidHash(profileInfo.ProfileHash) || profileInfo.EthernetDhcp && layer != 2) ||
                !commercial && layer is not null)
            {
                await error.WriteLineAsync("Choix L2/L3 ou profil indisponible ; vérifier le profil et les options.");
                return 2;
            }
            ConsoleCredentials? secret = null;
            try
            {
                if (!managed && profileInfo.Authentication == "DirectoryPassword") secret = readCredentials();
                var reply = await Send("Connect", id, profileInfo.Protocol, layer, adapter, managed ? null : profileInfo.ProfileHash, secret);
                return await WriteResponse(reply, new { reply.Result, reply.State });
            }
            finally
            {
                if (secret is not null) CryptographicOperations.ZeroMemory(secret.ProtectedPassword);
            }
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or
            OperationCanceledException or JsonException or ArgumentException or InvalidOperationException or
            CryptographicException or System.Management.ManagementException or System.Security.SecurityException or
            System.ComponentModel.Win32Exception)
        {
            // IPC replies, exception messages and command arguments can contain private data.
            string message = e switch
            {
                OperationCanceledException => "Délai IPC dépassé ; vérifier les services du client.",
                UnauthorizedAccessException or System.Security.SecurityException => "Accès local refusé ; vérifier les droits de l'opérateur.",
                JsonException or InvalidDataException => "Réponse ou saisie invalide ; vérifier le profil et les services du client.",
                InvalidOperationException => "Console interactive ou opération indisponible ; vérifier la session locale.",
                CryptographicException => "Protection des identifiants indisponible ; vérifier la session Windows.",
                _ => "Service local non confirmé ; vérifier son état et son identité."
            };
            await error.WriteLineAsync(message);
            return 4;
        }
    }

    static async Task<int> Usage(TextWriter error)
    {
        await error.WriteLineAsync("Usage : --client status|profiles|adapters|off|diagnostics ; --client on <profil> [--layer 2|3] [--adapter GUID]");
        return 2;
    }
}
