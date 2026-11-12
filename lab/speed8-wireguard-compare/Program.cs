using System.Diagnostics;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.WireGuard;

// Ce banc n'est pas une autorisation de session du produit ni un profil de production.
try
{
    if (args.SequenceEqual(["--self-test"])) { Bench.Test(); await PeerFiles.TestAsync(); return 0; }
    if (args.Length is not (3 or 5) || args[0] != "LAB_ONLY_HOST_ROUTE" || !int.TryParse(args[2], out int seconds) || seconds is < 60 or > 900 ||
        (args.Length == 5 && args[3] != "--peer-file"))
        throw new ArgumentException("Usage : LAB_ONLY_HOST_ROUTE chemin-absolu-wireguard.dll durée-secondes [--peer-file chemin-absolu]");
    if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows requis");
    var started = Stopwatch.StartNew();
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; deadline.Cancel(); };
    var identity = Bench.CheckGuest();
    using var mutex = new Mutex(true, "Global\\KermariaSpeed8WireGuardCompare", out bool owned);
    if (!owned) throw new InvalidOperationException("Comparateur déjà actif.");
    var files = args.Length == 5 ? PeerFiles.OpenProtected(args[4]) : null;
    Bench.CheckPreflight(identity);
    var authorization = new LabAuthorization(started, TimeSpan.FromSeconds(seconds), deadline.Token);
    var hash = Convert.FromHexString("B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3");
    using var keys = await WindowsWireGuardEngine.CreateKeyPairAsync(args[1], hash, authorization, deadline.Token);
    Bench.Log("public_key", new { value = Convert.ToBase64String(keys.PublicKey), identity.Role, prefix = 32, expiresSeconds = seconds });
    files?.WritePublic(keys.PublicKey, identity.Role);
    using var monitorStop = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
    var monitor = files?.MonitorStopAsync(deadline, monitorStop.Token) ?? Task.CompletedTask;
    Bench.Log("awaiting_peer_public_key", new { });
    var line = files is null ? await Console.In.ReadLineAsync(deadline.Token) : await files.WaitForPeerAsync(deadline.Token);
    byte[] peer = Bench.ParsePeer(line, keys.PublicKey);
    try
    {
        Bench.CheckPreflight(identity);
        var configuration = new WireGuardManagedConfiguration
        {
            LibraryPath = args[1], LibrarySha256 = hash, PrivateKey = keys.PrivateKey, PeerPublicKey = peer,
            Endpoint = new IPEndPoint(IPAddress.Parse(identity.PeerTransport), 51888),
            LocalAddress = IPAddress.Parse(identity.LocalTunnel), LocalPrefixLength = 32,
            AllowedIps = [new(IPAddress.Parse(identity.PeerTunnel), 32)], PersistentKeepaliveSeconds = 5
        };
        await using var session = await WindowsWireGuardListeningEngine.StartWithManagedNetworkAsync(configuration, 51888, authorization, deadline.Token);
        Bench.Log("started", new { identity.Role, identity.LocalTunnel, identity.PeerTunnel, prefix = 32, udpPort = 51888 });
        try
        {
            while (true)
            {
                var observation = await session.ObserveAsync(deadline.Token);
                Bench.Log("observation", new { observation.Negotiated, observation.InterfaceIndex, observation.TxBytes, observation.RxBytes, observation.LastHandshake });
                await Task.Delay(TimeSpan.FromSeconds(5), deadline.Token);
            }
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
    }
    finally { CryptographicOperations.ZeroMemory(peer); }
    await monitorStop.CancelAsync();
    await monitor;
    Bench.Log("cleaned", new { });
    return 0;
}
catch (OperationCanceledException) { Bench.Log("cancelled", new { }); return 0; }
catch (Exception error) { Bench.Log("error", new { type = error.GetType().Name }); return 1; }

internal sealed class LabAuthorization(Stopwatch elapsed, TimeSpan limit, CancellationToken stop) : INativeAuthorization
{
    public void Check()
    {
        stop.ThrowIfCancellationRequested();
        if (elapsed.Elapsed >= limit) throw new UnauthorizedAccessException("Expiration du banc.");
    }
}

internal sealed record Guest(string Role, string Uuid, string TransportMac, string LocalTransport, string PeerTransport, string LocalTunnel, string PeerTunnel);

internal static class Bench
{
    private static readonly Guest Controller = new("controller", "28a326a2-2bb1-4480-899e-71825c2b9405", "00155D00D46A", "198.18.10.1", "198.18.10.2", "10.254.88.1", "10.254.88.2");
    private static readonly Guest Client = new("client", "ad8b4d49-9fc3-420a-885f-636d2980675c", "00155D77AA10", "198.18.10.2", "198.18.10.1", "10.254.88.2", "10.254.88.1");
    // MAC controller confirmed by the lab CRL feed: 00-15-5D-00-D4-6A.
    internal static Guest Match(string name, string uuid) => (name, uuid.ToLowerInvariant()) switch
    {
        ("KVP-MCTRL-LAB", "28a326a2-2bb1-4480-899e-71825c2b9405") => Controller,
        ("KVP-SPEED8-CLI", "ad8b4d49-9fc3-420a-885f-636d2980675c") => Client,
        _ => throw new UnauthorizedAccessException("Machine hors banc.")
    };
    internal static Guest CheckGuest()
    {
        using var query = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        var uuids = query.Get().Cast<ManagementObject>().Select(x => (string)x["UUID"]).ToArray();
        using var systemQuery = new ManagementObjectSearcher("SELECT Manufacturer,Model,PartOfDomain FROM Win32_ComputerSystem");
        var systems = systemQuery.Get().Cast<ManagementObject>().ToArray();
        if (uuids.Length != 1 || systems.Length != 1 || (string)systems[0]["Manufacturer"] != "Microsoft Corporation" ||
            (string)systems[0]["Model"] != "Virtual Machine" || (bool)systems[0]["PartOfDomain"])
            throw new UnauthorizedAccessException("VM Hyper-V isolée requise.");
        return Match(Environment.MachineName, uuids[0]);
    }
    internal static void CheckPreflight(Guest guest)
    {
        var adapters = NetworkInterface.GetAllNetworkInterfaces();
        var transport = adapters.Where(n => n.OperationalStatus == OperationalStatus.Up && n.GetPhysicalAddress().ToString() == guest.TransportMac &&
            n.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase) && n.GetIPProperties().UnicastAddresses.Any(a => a.Address.ToString() == guest.LocalTransport && a.PrefixLength == 24)).ToArray();
        if (transport.Length != 1) throw new InvalidOperationException("Interface de transport inattendue.");
        using var physical = new ManagementObjectSearcher("SELECT MACAddress FROM Win32_NetworkAdapter WHERE PhysicalAdapter=True AND NetEnabled=True");
        foreach (ManagementObject nic in physical.Get())
            if (((string?)nic["MACAddress"])?.Replace(":", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).ToUpperInvariant() != guest.TransportMac)
                throw new InvalidOperationException("Interface physique supplémentaire active.");
        if (adapters.SelectMany(n => n.GetIPProperties().UnicastAddresses).Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork &&
            a.Address.GetAddressBytes() is [10, 254, 88, <= 3])) throw new InvalidOperationException("Sous-réseau de test déjà utilisé.");
        using var routes = new ManagementObjectSearcher("SELECT Destination,Mask FROM Win32_IP4RouteTable WHERE Destination='0.0.0.0' AND Mask='0.0.0.0'");
        if (routes.Get().Count != 0) throw new InvalidOperationException("Route IPv4 par défaut interdite.");
        if (Process.GetProcesses().Any(p => { try { return p.ProcessName.Equals("Speed8Peer", StringComparison.OrdinalIgnoreCase) || p.ProcessName.Equals("iperf3", StringComparison.OrdinalIgnoreCase); } catch (InvalidOperationException) { return false; } finally { p.Dispose(); } }))
            throw new InvalidOperationException("Pair Kermaria actif.");
        using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        probe.Bind(new IPEndPoint(IPAddress.Any, 51888));
    }
    internal static byte[] ParsePeer(string? input, byte[] own)
    {
        if (input is null || input.Length != 44) throw new InvalidDataException("Clé publique absente.");
        byte[] key = Convert.FromBase64String(input);
        if (key.Length != 32 || !key.AsSpan().ContainsAnyExcept((byte)0) || CryptographicOperations.FixedTimeEquals(key, own) || Convert.ToBase64String(key) != input)
            throw new InvalidDataException("Clé publique invalide.");
        return key;
    }
    internal static void Log(string name, object data) => Console.WriteLine(JsonSerializer.Serialize(new { mode = "LAB_ONLY", @event = name, data }));
    internal static void Test()
    {
        if (Match("KVP-MCTRL-LAB", Controller.Uuid).TransportMac != "00155D00D46A" || Match("KVP-SPEED8-CLI", Client.Uuid).LocalTunnel != "10.254.88.2") throw new Exception("Identité");
        try { Match("KVP-SPEED8-CLI", Controller.Uuid); throw new Exception("Mauvaise VM acceptée"); } catch (UnauthorizedAccessException) { }
        byte[] own = Enumerable.Repeat((byte)1, 32).ToArray(), other = Enumerable.Repeat((byte)2, 32).ToArray();
        if (!ParsePeer(Convert.ToBase64String(other), own).SequenceEqual(other)) throw new Exception("Clé publique");
        try { ParsePeer(Convert.ToBase64String(own), own); throw new Exception("Clé identique acceptée"); } catch (InvalidDataException) { }
        Console.WriteLine("PASS : identités et clés publiques sur fixtures ; aucune session native.");
    }
}
