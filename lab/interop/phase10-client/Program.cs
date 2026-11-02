using System.Net;
using System.Diagnostics.Tracing;
using System.Net.Quic;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kermaria.Agent;

internal sealed record Settings(string Role, IPEndPoint Local, IPEndPoint Remote, string ServerName,
    string RootHash, string ClientHash, string Org, string Hub, byte[] LocalMac, byte[] PeerMac,
    uint Port, ushort Vlan, byte[] RunId, int Seconds);

internal static class Program
{
    private static readonly string[] Keys = ["lab-only", "provisioning-proof", "role", "local", "remote", "server-name", "root-sha256", "client-sha256", "org", "hub", "local-mac", "peer-mac", "port", "vlan", "run-id", "seconds"];
    private static Settings Parse(string[] args)
    {
        var values = new Dictionary<string,string>(StringComparer.Ordinal);
        if (args.Length != Keys.Length * 2) throw new ArgumentException("Tous les paramètres sont obligatoires, une seule fois.");
        for (int i = 0; i < args.Length; i += 2)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal) || !Keys.Contains(args[i][2..]) ||
                !values.TryAdd(args[i][2..], args[i+1])) throw new ArgumentException("Paramètre inconnu ou répété.");
        }
        string Get(string key) => values.TryGetValue(key, out var value) && !string.IsNullOrWhiteSpace(value) && value == value.Trim() ? value : throw new ArgumentException($"Paramètre --{key} absent ou vide.");
        if (Get("lab-only") != "LAB_ONLY") throw new ArgumentException("Opt-in LAB_ONLY requis.");
        var proof = Get("provisioning-proof");
        if (proof.Length > 256 || proof.Any(char.IsControl)) throw new ArgumentException("Référence de provisionnement invalide.");
        string role = Get("role");
        if (role is not ("A" or "B")) throw new ArgumentException("Rôle A ou B requis.");
        if (!IPEndPoint.TryParse(Get("local"), out var local) || !IPEndPoint.TryParse(Get("remote"), out var remote) ||
            local.Port == 0 || !QuicTransportLab.IsLabPair(local, remote) || local.Equals(remote)) throw new ArgumentException("Endpoints LAB_ONLY explicites invalides.");
        string expectedLocal = role == "A" ? "198.18.10.2" : "198.18.20.2";
        string expectedRemote = role == "A" ? "198.18.10.1" : "198.18.20.1";
        if (local.Address.ToString() != expectedLocal || remote.Address.ToString() != expectedRemote)
            throw new ArgumentException("Endpoints différents des interfaces de contrôle de la VM désignée.");
        string server = Get("server-name");
        if (server.Length > 253 || server.Any(char.IsControl)) throw new ArgumentException("Nom serveur invalide.");
        static string Hash(string value) { if (value.Length != 64 || !value.All(Uri.IsHexDigit)) throw new ArgumentException("SHA-256 invalide."); return value.ToUpperInvariant(); }
        static byte[] Hex(string value, int length) { if (value.Length != length * 2 || !value.All(Uri.IsHexDigit)) throw new ArgumentException("Valeur hexadécimale invalide."); return Convert.FromHexString(value); }
        var localMac = Hex(Get("local-mac"),6); var peerMac = Hex(Get("peer-mac"),6);
        if ((localMac[0] & 1) != 0 || (peerMac[0] & 1) != 0 || localMac.All(b => b == 0) || peerMac.All(b => b == 0) || localMac.SequenceEqual(peerMac)) throw new ArgumentException("MAC unicast distinctes requises.");
        if (!uint.TryParse(Get("port"), out uint port) || port == 0 || !ushort.TryParse(Get("vlan"), out ushort vlan) || vlan is < 1 or > 4094 ||
            !int.TryParse(Get("seconds"), out int seconds) || seconds is < 2 or > 120) throw new ArgumentException("Port, VLAN ou durée invalide.");
        var run = Hex(Get("run-id"),16); if (run.All(b => b == 0)) throw new ArgumentException("Identifiant de recette nul.");
        string org=Get("org"), hub=Get("hub"); _ = QuicAdmissionLab.Request(org,hub);
        return new(role,local,remote,server,Hash(Get("root-sha256")),Hash(Get("client-sha256")),org,hub,localMac,peerMac,port,vlan,run,seconds);
    }

    private static X509Certificate2 Find(StoreName name, string hash, bool privateKey)
    {
        using var store = new X509Store(name, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        X509Certificate2? selected = null;
        try
        {
            foreach (var candidate in store.Certificates)
            {
                using (candidate)
                {
                    if (Convert.ToHexString(SHA256.HashData(candidate.RawData)) != hash) continue;
                    if (selected is not null || (privateKey && !candidate.HasPrivateKey))
                        throw new InvalidOperationException($"Certificat LocalMachine/{name} ambigu ou sans clé privée associée.");
                    selected = new X509Certificate2(candidate);
                }
            }
            return selected ?? throw new InvalidOperationException($"Certificat LocalMachine/{name} absent.");
        }
        catch { selected?.Dispose(); throw; }
    }

    private static byte[] Frame(byte[] source, byte[] destination, string role, byte[] run)
    {
        var frame = new byte[60]; destination.CopyTo(frame,0); source.CopyTo(frame,6);
        frame[12]=0x88; frame[13]=0xb5; Encoding.ASCII.GetBytes("KVP10LAB").CopyTo(frame,14);
        frame[22]=(byte)role[0]; run.CopyTo(frame,23); return frame;
    }

    // Both directions must finish before the caller disposes the QUIC session.
    // Preserve the first failure while still observing and draining the peer.
    private static async Task RunDuplex(Func<CancellationToken,Task> send,
        Func<CancellationToken,Task> receive, CancellationToken token)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var rx = receive(stop.Token);
        var tx = send(stop.Token);
        try
        {
            var first = await Task.WhenAny(rx, tx);
            await first;
            if (first == rx) throw new EndOfStreamException("Réception terminée avant l'émission.");
            stop.Cancel();
            try { await rx; }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            token.ThrowIfCancellationRequested();
        }
        finally
        {
            stop.Cancel();
            try { await Task.WhenAll(tx, rx); } catch { /* preserve the first result */ }
        }
    }

    private static async Task<int> Run(Settings s)
    {
        using var root=Find(StoreName.Root,s.RootHash,false);
        using var client=Find(StoreName.My,s.ClientHash,true);
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(s.Seconds+15));
        var options=new QuicTransportOptionsLab(s.Local,s.Remote,s.ServerName,root,client,new("phase10-"+s.Role,s.Org,s.Hub,"phase10",1));
        await using var session=await QuicTransportLab.ConnectV3Async(options,deadline.Token);
        var admission=session.AdmissionV3 ?? throw new InvalidDataException("Admission KVP3 absente.");
        if (!admission.Mac.Span.SequenceEqual(s.LocalMac) || admission.Port != s.Port || admission.Vlan != s.Vlan) throw new InvalidDataException("Liaison KVP3 différente des valeurs attendues.");
        Console.WriteLine($"LAB_ONLY admission role={s.Role} local={s.Local} distant={s.Remote} port={admission.Port} vlan={admission.Vlan} revision={admission.Revision} expiration={admission.ExpiresAtUnixSeconds}");
        byte[] outgoing=Frame(s.LocalMac,s.PeerMac,s.Role,s.RunId), expected=Frame(s.PeerMac,s.LocalMac,s.Role=="A" ? "B" : "A",s.RunId);
        int sent=0, received=0, other=0;
        async Task Receive(CancellationToken stop)
        {
            while (true)
            {
                var frame=await session.ReadAsync(stop);
                if (frame is null) throw new EndOfStreamException("Session fermée par le serveur.");
                if (frame.AsSpan().SequenceEqual(expected)) Interlocked.Increment(ref received);
                else Interlocked.Increment(ref other);
            }
        }
        async Task Send(CancellationToken stop)
        {
            var until=System.Diagnostics.Stopwatch.StartNew();
            while (until.Elapsed < TimeSpan.FromSeconds(s.Seconds))
            {
                _=admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
                await session.WriteAsync(outgoing,stop); Interlocked.Increment(ref sent);
                await Task.Delay(250,stop);
            }
        }
        await RunDuplex(Send, Receive, deadline.Token);
        Console.WriteLine($"LAB_ONLY resultat role={s.Role} run={Convert.ToHexString(s.RunId)} ecritures_locales={sent} trames_pair_identiques={received} autres_trames={other}");
        if (received == 0) { Console.Error.WriteLine("ECHEC : aucune trame attendue reçue ; les écritures locales ne prouvent pas une livraison distante."); return 2; }
        Console.WriteLine("OK : au moins une trame synthétique attendue reçue localement ; vérifier séparément le résultat du pair.");
        return 0;
    }

    private static async Task SelfTest()
    {
        string[] args=["--lab-only","LAB_ONLY","--provisioning-proof","autorisation-test","--role","A","--local","198.18.10.2:1000","--remote","198.18.10.1:2000","--server-name","lab.test","--root-sha256",new string('A',64),"--client-sha256",new string('B',64),"--org","lab-org","--hub","lab","--local-mac","020000000001","--peer-mac","020000000002","--port","1","--vlan","10","--run-id",new string('1',32),"--seconds","2"];
        var s=Parse(args); var f=Frame(s.LocalMac,s.PeerMac,s.Role,s.RunId);
        if (f.Length!=60 || !f.AsSpan(0,6).SequenceEqual(s.PeerMac) || !f.AsSpan(6,6).SequenceEqual(s.LocalMac) || f[22] != (byte)'A') throw new Exception("Trame incorrecte.");
        void Reject(string key,string value) { var copy=(string[])args.Clone(); copy[Array.IndexOf(copy,"--"+key)+1]=value; try { _=Parse(copy); } catch (ArgumentException) { return; } throw new Exception("Refus absent : "+key); }
        Reject("lab-only","NON"); Reject("provisioning-proof"," "); Reject("local","0.0.0.0:1"); Reject("remote","10.0.0.1:2"); Reject("local","198.18.10.2:0"); Reject("local","198.18.20.2:1000"); Reject("remote","198.18.20.1:2000"); Reject("role","C"); Reject("client-sha256","AA"); Reject("peer-mac","020000000001"); Reject("run-id",new string('0',32)); Reject("vlan","0"); Reject("seconds","121");
        bool drained = false;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task BlockedSend(CancellationToken token)
        {
            started.TrySetResult();
            try { await Task.Delay(Timeout.Infinite, token); }
            finally { drained = true; }
        }
        async Task FailedReceive(CancellationToken token)
        {
            await started.Task.WaitAsync(token);
            throw new IOException("panne RX simulée");
        }
        try { await RunDuplex(BlockedSend, FailedReceive, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("panne RX non propagée"); }
        catch (IOException e) when (e.Message == "panne RX simulée") { }
        if (!drained) throw new Exception("émission non drainée après panne RX");
        bool rxDrained = false;
        async Task BlockedReceive(CancellationToken token)
        {
            try { await Task.Delay(Timeout.Infinite, token); }
            finally { rxDrained = true; }
        }
        await RunDuplex(_ => Task.CompletedTask, BlockedReceive, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(3));
        if (!rxDrained) throw new Exception("réception non drainée après fin TX");
        async Task FailedWhileDraining(CancellationToken token)
        {
            try { await Task.Delay(Timeout.Infinite, token); }
            finally { throw new IOException("panne RX au drainage"); }
        }
        try { await RunDuplex(_ => Task.CompletedTask, FailedWhileDraining, CancellationToken.None); throw new Exception("panne au drainage masquée"); }
        catch (IOException e) when (e.Message == "panne RX au drainage") { }
        rxDrained = false;
        try { await RunDuplex(_ => Task.FromException(new IOException("panne TX simulée")), BlockedReceive, CancellationToken.None); throw new Exception("panne TX non propagée"); }
        catch (IOException e) when (e.Message == "panne TX simulée") { }
        if (!rxDrained) throw new Exception("réception non drainée après panne TX");
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        try { await RunDuplex(_ => Task.CompletedTask, BlockedReceive, cancelled.Token); throw new Exception("annulation externe masquée"); }
        catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { }
        Console.WriteLine("OK tests locaux : validation CLI, trame et drainage bidirectionnel simulé ; aucune connexion ni lecture de certificat.");
    }
    private static async Task<int> Main(string[] args)
    {
        try
        {
            if (args.Length==1 && args[0]=="--check-quic") return CheckQuic();
            if (args.Length==1 && args[0]=="--self-test") { await SelfTest(); return 0; }
            return await Run(Parse(args));
        }
        catch (Exception e) { Console.Error.WriteLine($"ECHEC LAB_ONLY : {e.GetType().Name} : {e.Message}"); return 1; }
    }

    private static int CheckQuic()
    {
        // Subscribe before the first IsSupported read: initialization is cached
        // for the process. No certificate, connection, listener or driver is used.
        using var trace = new QuicStartupTrace();
        Console.WriteLine($"LAB_ONLY runtime={RuntimeInformation.FrameworkDescription} os={Environment.OSVersion} architecture={RuntimeInformation.ProcessArchitecture} ipv6={Socket.OSSupportsIPv6}");
        Console.WriteLine($"LAB_ONLY msquic_attendu={Path.Combine(AppContext.BaseDirectory, "msquic.dll")}");
        bool supported = QuicConnection.IsSupported;
        Console.WriteLine($"LAB_ONLY quic_disponible={supported} ; contrôle local uniquement, aucune session VPN validée.");
        return supported ? 0 : 2;
    }

    private sealed class QuicStartupTrace : EventListener
    {
        protected override void OnEventSourceCreated(EventSource source)
        {
            if (source.Name == "Private.InternalDiagnostics.System.Net.Quic")
                EnableEvents(source, EventLevel.Verbose, EventKeywords.All);
        }

        protected override void OnEventWritten(EventWrittenEventArgs e) =>
            Console.WriteLine($"LAB_ONLY diagnostic_quic={e.EventName} {string.Join(" | ", e.Payload?.Select(p => p?.ToString()) ?? [])}");
    }
}
