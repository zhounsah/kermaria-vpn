using System.Diagnostics;
using System.Management;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Security.AccessControl;
using System.Text;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.NativeVpn;

internal sealed record LabConfig(Guid MachineId, string ServerName, string ServerAddress, string WireguardPublicKey, string WireguardLibrarySha256, string ServerCertificateThumbprint, string[]? Protocols = null, SpeedTestOptions? SpeedTest = null, string LabHypervisor = "QEMU", string MachineName = "KVP-NATIVE-LAB", string ClientTransportMac = "5254004B5650");
internal sealed record Pbk(string Protocol, Guid CampaignId, Guid EntryId, string EntryName, string PhonebookPath, string PhonebookSha256);

internal static class Program
{
    const string Payload = @"C:\LAB_ONLY\payload";
    const string Sid = "S-1-5-18";
    static readonly List<object> Events = [];
    static int failureCount;
    static readonly string CampaignToken = Guid.NewGuid().ToString("N");
    static FileStream? serial;
    static string Dir => L3ActiveProfiles.DirectoryPath;
    static SpeedTestOptions? speed;
    static void SpeedRecord(object item)
    {
        Events.Add(item); string line = JsonSerializer.Serialize(item, NativeGrantVerifier.Json);
        Console.WriteLine(line);
        if (serial is not null) { serial.Write(Encoding.UTF8.GetBytes(line + "\n")); serial.Flush(); }
        File.WriteAllText(Path.Combine(@"C:\LAB_ONLY", "native-results.json"), JsonSerializer.Serialize(Events, NativeGrantVerifier.Json));
    }
    static void Emit(string stage, string? protocol = null, int? cycle = null, string? errorType = null, int? pingSuccess = null)
    {
        if (stage == "failed") failureCount++;
        var item = new { timestamp = DateTimeOffset.UtcNow, stage, protocol, cycle, errorType, pingSuccess, actualNative = stage is "connected" or "probe" or "revoked" or "disconnected", delegation = "LAB_ONLY" };
        Events.Add(item); string line = JsonSerializer.Serialize(item, NativeGrantVerifier.Json);
        Console.WriteLine(line);
        try { if (serial is not null) { var data = Encoding.UTF8.GetBytes(line + "\n"); serial.Write(data); serial.Flush(); } } catch (IOException) { }
        File.WriteAllText(@"C:\LAB_ONLY\native-results.json", JsonSerializer.Serialize(Events, NativeGrantVerifier.Json));
    }
    static void WriteJson(string name, object value) => File.WriteAllText(Path.Combine(Dir, name), JsonSerializer.Serialize(value, NativeGrantVerifier.Json), new UTF8Encoding(false));
    static void SaveScriptOutput(string action, string stdout, string stderr)
    {
        const string path = @"C:\LAB_ONLY\prepare-guest-error.txt";
        if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new IOException("Journal de préparation redirigé");
        using var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        var security = file.GetAccessControl();
        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || owner.Value is not (Sid or "S-1-5-32-544"))
            throw new UnauthorizedAccessException("Propriétaire du journal de laboratoire inattendu");
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && ((SecurityIdentifier)rule.IdentityReference).Value is not (Sid or "S-1-5-32-544"))
                throw new UnauthorizedAccessException("Journal accessible hors du laboratoire");
        file.Seek(0, SeekOrigin.End);
        using var writer = new StreamWriter(file, new UTF8Encoding(false));
        writer.WriteLine($"[{DateTimeOffset.UtcNow:O}] {action}");
        writer.WriteLine("stdout:"); writer.WriteLine(stdout);
        writer.WriteLine("stderr:"); writer.WriteLine(stderr);
    }
    static async Task Script(string action)
    {
        var psi = new ProcessStartInfo(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string a in new[] { "-NoProfile", "-NonInteractive", "-File", Path.Combine(Payload, "Prepare-GuestNative.ps1"), "-Action", action, "-CampaignToken", CampaignToken }) psi.ArgumentList.Add(a);
        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Démarrage préparation impossible");
        var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync();
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        try { await process.WaitForExitAsync(deadline.Token); }
        catch { process.Kill(true); await process.WaitForExitAsync(); SaveScriptOutput(action, await stdout, await stderr); throw; }
        SaveScriptOutput(action, await stdout, await stderr);
        if (process.ExitCode != 0) throw new InvalidOperationException("Préparation invitée échouée");
    }
    static LabConfig Check(string[] args)
    {
        if (args.Length != 1 || args[0] != "--lab-only" || !string.Equals(AppContext.BaseDirectory.TrimEnd('\\'), Payload, StringComparison.OrdinalIgnoreCase) ||
            Environment.MachineName is not ("KVP-NATIVE-LAB" or "KVP-SPEED8-CLI") || WindowsIdentity.GetCurrent().User?.Value != Sid)
            throw new UnauthorizedAccessException("Contexte LAB_ONLY refusé");
        using var json = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(Payload, "lab-config.json")));
        NativeGrantVerifier.NoDuplicates(json.RootElement);
        var config = json.Deserialize<LabConfig>(NativeGrantVerifier.Json) ?? throw new InvalidDataException();
        if (config.MachineId == Guid.Empty || NativeClientProfiles.MachineId() != config.MachineId || config.ServerName != "vpn-gw.lab.invalid" || config.ServerAddress != "198.18.90.1" ||
            config.WireguardLibrarySha256 is not { Length: 64 } || !config.WireguardLibrarySha256.All(Uri.IsHexDigit) ||
            config.ServerCertificateThumbprint is not { Length: 40 } || !config.ServerCertificateThumbprint.All(Uri.IsHexDigit) || Convert.FromBase64String(config.WireguardPublicKey).Length != 32)
            throw new UnauthorizedAccessException("Configuration LAB_ONLY invalide");
        if (config.Protocols is not null && (config.Protocols.Length is < 1 or > 3 || config.Protocols.Distinct(StringComparer.Ordinal).Count() != config.Protocols.Length || config.Protocols.Any(p => p is not ("wireguard" or "ikev2" or "l2tp_ipsec")))) throw new InvalidDataException("Périmètre des protocoles du banc invalide");
        using var search = new ManagementObjectSearcher("SELECT Manufacturer, Model FROM Win32_ComputerSystem");
        var systems = search.Get().Cast<ManagementObject>().ToArray();
        bool qemu = config.LabHypervisor == "QEMU" && config.MachineName == "KVP-NATIVE-LAB" && systems.Length == 1 &&
            (((string?)systems[0]["Manufacturer"] ?? "").Contains("QEMU", StringComparison.OrdinalIgnoreCase) || ((string?)systems[0]["Model"] ?? "").Contains("QEMU", StringComparison.OrdinalIgnoreCase));
        bool hyperv = config.LabHypervisor == "Hyper-V" && config.MachineName == "KVP-SPEED8-CLI" && systems.Length == 1 &&
            (string?)systems[0]["Manufacturer"] == "Microsoft Corporation" && (string?)systems[0]["Model"] == "Virtual Machine";
        if ((!qemu && !hyperv) || Environment.MachineName != config.MachineName || config.ClientTransportMac.Length != 12 || !config.ClientTransportMac.All(Uri.IsHexDigit))
            throw new UnauthorizedAccessException("Hyperviseur ou identité de laboratoire non approuvés");
        if (config.SpeedTest is { } s && (s.Seconds is < 10 or > 60 || s.Repetitions is < 1 or > 5 || s.WarmupSeconds is < 1 or > 5)) throw new InvalidDataException("Mesure de débit hors bornes");
        return config;
    }
    static async Task<bool> Run(NativeClientProfile profile, ECDsa key, Guid machine, int cycle)
    {
        var now = DateTimeOffset.UtcNow;
        var grant = new NativeGrant("kermaria-native-grant-v1", "LAB_ONLY", machine, Sid, profile.Id, profile.Protocol, "org-lab", "hub-lab", NativeClientProfiles.Hash(profile), 1, cycle, now.AddSeconds(-1), now.AddMinutes(10), profile.AllowedPrefixes);
        string name = "native-grant-" + profile.Id + ".json";
        WriteJson(name, NativeGrantVerifier.Sign(grant, key, now));
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = new CancellationTokenSource();
        Task task = NativeClientSession.RunAsync(profile, Sid, value => { if (value) ready.TrySetResult(); }, stop.Token, _ => { });
        bool reached = false, timedOut = false, revocationConfirmed = false;
        try
        {
            Task first = await Task.WhenAny(ready.Task, task, Task.Delay(TimeSpan.FromSeconds(90)));
            if (first != ready.Task) { if (first == task) await task; throw new TimeoutException(); }
            reached = true; Emit("connected", profile.Protocol, cycle);
            int success = 0;
            using (var ping = new Ping()) for (int i = 0; i < 3; i++)
            {
                try { if ((await ping.SendPingAsync(profile.PeerIp, 1000)).Status == IPStatus.Success) success++; } catch (PingException) { }
            }
            Emit("probe", profile.Protocol, cycle, pingSuccess: success);
            if (success != 3) throw new IOException("Sondes ICMP incomplètes");
            if (speed is not null) await TcpSpeedTest.RunAsync(profile.Protocol, profile.LocalIp, profile.PeerIp, speed, SpeedRecord, stop.Token);
            else await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(15)));
            if (task.IsCompleted) await task;
            if (cycle == 2)
            {
                File.Copy(Path.Combine(Dir, "invalid-grant.json"), Path.Combine(Dir, name), true);
                if (await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(30))) != task) { timedOut = true; throw new TimeoutException(); }
                try { await task; throw new InvalidOperationException("Révocation sans erreur"); }
                catch (UnauthorizedAccessException) { revocationConfirmed = true; Emit("revoked", profile.Protocol, cycle); }
            }
        }
        catch (Exception ex) { Console.Error.WriteLine(ex.ToString()); Emit("failed", profile.Protocol, cycle, ex.GetType().Name); }
        finally
        {
            stop.Cancel();
            if (await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(30))) != task) { timedOut = true; Emit("failed", profile.Protocol, cycle, "TeardownTimeout"); }
            else
            {
                bool cleanupConfirmed = true;
                try { await task; } catch (OperationCanceledException) { } catch (Exception ex) { if (!revocationConfirmed || ex is not UnauthorizedAccessException) { Emit("failed", profile.Protocol, cycle, ex.GetType().Name); cleanupConfirmed = false; } }
                if (reached && cleanupConfirmed) Emit("disconnected", profile.Protocol, cycle);
                if (!cleanupConfirmed) timedOut = true;
            }
        }
        return !timedOut;
    }
    static async Task<int> Main(string[] args)
    {
        if(args.Length==2 && args[0]=="--multiprotocol-lab")return await Kermaria.NativeLab.MultiprotocolProof.Run(args[1]);
        bool prepared = false;
        int result = 1;
        try
        {
            if (args.Length == 5 && args[0] == "--normalize-pbk")
            {
                _ = Check(["--lab-only"]);
                Kermaria.NativeVpn.Ras.RasLabProvisioning.DisableImplicitReconnect(args[1], args[2], Guid.Parse(args[3]), Guid.Parse(args[4]));
                Console.WriteLine("LAB_PBK_NORMALIZED");
                return 0;
            }
            LabConfig c = Check(args);
            if (c.LabHypervisor == "QEMU")
                try { serial = new FileStream(@"\\.\COM1", FileMode.Open, FileAccess.Write, FileShare.ReadWrite); } catch (IOException) { }
            Console.WriteLine("LAB_PROTOCOL_SCOPE=" + string.Join(",", c.Protocols ?? ["wireguard", "ikev2", "l2tp_ipsec"]));
            Emit("preparing"); prepared = true; await Script("Prepare");
            speed = c.SpeedTest;
            if (speed is not null) await TcpSpeedTest.RunAsync("baseline", "198.18.90.2", c.ServerAddress, speed, SpeedRecord, CancellationToken.None);
            var pbks = JsonSerializer.Deserialize<Pbk[]>(File.ReadAllText(Path.Combine(Dir, "pbk.json")), new JsonSerializerOptions(JsonSerializerDefaults.Web)) ?? throw new InvalidDataException();
            NativeRasProfile Ras(string protocol) { var p = pbks.Single(x => x.Protocol == protocol); return new(p.PhonebookPath, p.PhonebookSha256, p.EntryName, p.EntryId, p.CampaignId, protocol == "ikev2" ? "MachineCertificate" : "LabMschapV2", protocol == "ikev2" ? null : "lab-client", null, protocol == "ikev2" ? null : Path.Combine(Dir, "native-ppp.key"), c.ServerCertificateThumbprint.ToUpperInvariant()); }
            NativeClientProfile Profile(string id, string protocol, ushort port, string local, string peer, NativeRasProfile? ras = null, NativeWireGuardProfile? wg = null) => new(id, "LAB_ONLY " + protocol, protocol, "org-lab", "hub-lab", c.ServerAddress, port, c.ServerName, local, peer, [peer + "/32"], ras, wg);
            NativeClientProfile[] profiles = [Profile("wireguard", "wireguard", 51820, "10.254.86.2", "10.254.86.1", wg: new(Path.Combine(Payload, "wireguard.dll"), c.WireguardLibrarySha256.ToUpperInvariant(), Path.Combine(Dir, "native-wg.key"), c.WireguardPublicKey)), Profile("ikev2", "ikev2", 500, "10.254.84.2", "10.254.84.1", Ras("ikev2")), Profile("l2tp", "l2tp_ipsec", 1701, "10.254.85.2", "10.254.85.1", Ras("l2tp_ipsec"))];
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            WriteJson("native-trust.json", new NativeTrustDocument("kermaria-native-trust-v1", "LAB_ONLY", c.MachineId, Convert.ToBase64String(key.ExportSubjectPublicKeyInfo())));
            WriteJson("native-profiles.json", new NativeProfileDocument("kermaria-native-profiles-v1", "LAB_ONLY", c.MachineId, profiles));
            WriteJson("invalid-grant.json", new { invalid = true });
            foreach (var profile in profiles.Where(p => c.Protocols is null || c.Protocols.Contains(p.Protocol, StringComparer.Ordinal))) for (int cycle = 1; cycle <= (speed is null ? 2 : 1); cycle++) if (!await Run(profile, key, c.MachineId, cycle)) throw new TimeoutException("Nettoyage natif non confirmé");
            result = 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex.ToString()); if (prepared) Emit("failed", errorType: ex.GetType().Name); else Console.Error.WriteLine("Contexte ou configuration LAB_ONLY refusé : " + ex.GetType().Name); }
        finally { if (prepared) try { await Script("Cleanup"); } catch { Emit("failed", errorType: "CleanupFailed"); } }
        if (result == 0 && failureCount == 0) Emit("complete");
        serial?.Dispose();
        return result == 0 && failureCount == 0 ? 0 : 1;
    }
}
