using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Kermaria.Configuration;

// The launcher must independently verify the SMBIOS UUID before supplying the marker.
// This program is a single-guest LAB_ONLY fixture, not an installer or provisioning test.
internal static class Program
{
    private const string ServiceName = "KermariaVpnTcpIngress";
    private const string GuestMarker = "ad8b4d49-9fc3-420a-885f-636d2980675c";
    private static async Task<int> Main(string[] args)
    {
        bool created = false, stopped = false, deleted = false, passed = false;
        bool ready = false, echo = false, relayIncremented = false, relayDecremented = false;
        int? servicePid = null;
        string stage = "validation", error = "";
        string? command = null, tokenPath = null;
        string? configDigest = null;
        int echoedBytes = 0;
        IngressRuntimeStatus? initial = null, transmitting = null, closed = null;
        byte[]? token = null;
        Scm? scm = null;
        try
        {
            if (!OperatingSystem.IsWindows() || args.Length != 5 || args[0] != "--lab-only" ||
                args[1] != "--root" || args[3] != "--guest-marker" || args[4] != GuestMarker ||
                !string.Equals(Environment.MachineName, "KVP-SPEED8-CLI", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("LAB_ONLY launcher contract rejected");
            using (var identity = WindowsIdentity.GetCurrent())
                if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true)
                    throw new InvalidOperationException("LocalSystem required");
            var root = Path.GetFullPath(args[2]);
            if (!string.Equals(root, args[2], StringComparison.OrdinalIgnoreCase) ||
                !Regex.IsMatch(root, @"\AC:\\LAB_ONLY\\KVP-INGRESS-RUNTIME-[A-Za-z0-9_-]+\z", RegexOptions.CultureInvariant) ||
                !Directory.Exists(root)) throw new InvalidOperationException("Invalid staged LAB_ONLY root");
            StorageSecurity.Verify(root, false);
            var rootInfo = new DirectoryInfo(root);
            rootInfo.SetAccessControl(StorageSecurity.CreateMachineDirectorySecurity());
            StorageSecurity.Verify(root, false);
            string host = Path.Combine(root, "host", "Kermaria.ServerProduction.Host.exe");
            if (!File.Exists(host)) throw new InvalidOperationException("Staged host missing");
            StorageSecurity.Verify(host, false);
            scm = new Scm();
            if (scm.Exists()) throw new InvalidOperationException("Canonical service already exists");

            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            token = Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
            tokenPath = Path.Combine(root, "observation.key");
            WriteProtected(tokenPath, token);
            string policyDigest = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            await using var fixture = new ObservationFixture("org-a", 1, policyDigest, token);
            int ingressPort = ReservePort();
            string configPath = Path.Combine(root, "ingress.json");
            var config = new {
                schema = "kermaria-tcp-ingress-host-v1", listenAddress = "127.0.0.1", listenPort = ingressPort,
                preferredBackendId = "fixture", backends = new[] { new { id = "fixture", address = "127.0.0.1",
                    port = fixture.BackendEndpoint.Port, sendProxyProtocolV2 = false, statusPort = fixture.StatusPort,
                    organization = "org-a", policyRevision = 1, policySha256 = policyDigest, tokenPath, remote = (object?)null } },
                maxConnections = 8, bufferSize = 16384, backlog = 32, connectTimeoutMs = 3000,
                sessionTimeoutMs = (int?)null, readinessMaxAgeMs = 5000, probeIntervalMs = 200,
                probeTimeoutMs = 1000, proxyProtocolV2 = (object?)null, dynamicPreference = true
            };
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(config);
            string digest = Convert.ToHexStringLower(SHA256.HashData(bytes));
            configDigest = digest;
            WriteProtected(configPath, bytes);
            var pref = new IngressPreferenceState(IngressPreferenceState.Schema, digest, 1, "fixture", Guid.NewGuid(),
                Convert.ToHexStringLower(SHA256.HashData("LAB_ONLY preference"u8)));
            WriteProtected(IngressPreferenceState.PathFor(configPath, digest), pref.Serialize());

            command = $"\"{host}\" --ingress-service --config \"{configPath}\" --config-sha256 {digest}";
            stage = "create_service";
            scm.Create(command);
            created = true;
            scm.AssertCommand(command);
            stage = "start_service";
            scm.Start();
            int pid = await scm.WaitRunning(deadline.Token);
            servicePid = pid;
            using var process = Process.GetProcessById(pid);
            if (!string.Equals(process.MainModule?.FileName, host, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("SCM process image mismatch");
            var read = typeof(EngineProvisionApi).GetMethod("ReadIngressRuntimeFrame", BindingFlags.NonPublic | BindingFlags.Static)
                ?? throw new MissingMethodException("Runtime reader unavailable");
            async Task<IngressRuntimeStatus> Observe()
            {
                if (process.HasExited || scm.RunningPid() != pid) throw new InvalidOperationException("SCM process changed");
                using var one = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
                one.CancelAfter(TimeSpan.FromSeconds(3));
                var frame = await (Task<byte[]?>)read.Invoke(null, [digest, pid, one.Token])!;
                if (frame is null) throw new IOException("Runtime not ready");
                if (process.HasExited || scm.RunningPid() != pid) throw new InvalidOperationException("SCM process changed");
                return IngressRuntimeProtocol.Parse(frame, digest, ["fixture"], DateTimeOffset.UtcNow);
            }
            async Task<IngressRuntimeStatus> WaitFor(Func<IngressRuntimeStatus, bool> predicate)
            {
                while (true)
                {
                    deadline.Token.ThrowIfCancellationRequested();
                    try { var observation = await Observe(); if (predicate(observation)) return observation; }
                    catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException && !deadline.IsCancellationRequested) { }
                    await Task.Delay(150, deadline.Token);
                }
            }
            stage = "observe_ready";
            initial = await WaitFor(s => s.ListenerBound && s.SelectionReady && s.PreferenceRevision == 1 &&
                s.PreferredBackendId == "fixture" && s.Backends[0].Ready && s.Backends[0].ActiveRelays == 0);
            ready = true;
            stage = "relay";
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, ingressPort, deadline.Token);
                byte[] payload = "LAB_ONLY relay check"u8.ToArray(), reply = new byte[payload.Length];
                await client.GetStream().WriteAsync(payload, deadline.Token);
                await client.GetStream().ReadExactlyAsync(reply, deadline.Token);
                if (!payload.AsSpan().SequenceEqual(reply)) throw new InvalidOperationException("Echo mismatch");
                echo = true;
                echoedBytes = reply.Length;
                transmitting = await WaitFor(s => s.Backends[0].ActiveRelays == 1);
                relayIncremented = true;
            }
            closed = await WaitFor(s => s.Backends[0].ActiveRelays == 0);
            relayDecremented = true;
            passed = true;
        }
        catch (Exception ex) { error = DescribeError(ex); }
        finally
        {
            if (created && scm is not null && command is not null)
            {
                try
                {
                    stage = passed ? "cleanup" : stage;
                    scm.AssertCommand(command);
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(45));
                    await scm.StopAndWait(cleanup.Token);
                    stopped = true;
                    scm.AssertCommand(command);
                    scm.Delete();
                    scm.DisposeService();
                    await scm.WaitAbsent(cleanup.Token);
                    deleted = true;
                }
                catch (Exception ex) { error = $"{error} cleanup:{DescribeError(ex)}".Trim(); }
            }
            if (stopped && tokenPath is not null)
            {
                try { File.Delete(tokenPath); } catch { /* Parent removes protected staging. */ }
            }
            if (token is not null) CryptographicOperations.ZeroMemory(token);
            scm?.Dispose();
        }
        Console.WriteLine(JsonSerializer.Serialize(new { labOnly = true, guest = "KVP-SPEED8-CLI", launcherSmbiosMarker = GuestMarker,
            passed = passed && deleted, stage, error, serviceCreated = created, serviceStopped = stopped, serviceAbsent = deleted,
            configDigest, echoedBytes, initial, transmitting, closed,
            servicePid, ready, echo, relayIncremented, relayDecremented,
            scope = "SCM and real runtime pipe; synthetic local observation; no MSI, signature or administrative registration proof" }));
        return passed && deleted ? 0 : 1;
    }

    private static string DescribeError(Exception error) => error is Win32Exception win32
        ? $"{error.GetType().Name}:{win32.NativeErrorCode}"
        : error.GetType().Name;

    private static void WriteProtected(string path, byte[] data)
    {
        using var file = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None,
            4096, FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity());
        file.Write(data); file.Flush(true); StorageSecurity.Verify(path, true);
    }
    private static int ReservePort()
    {
        using var socket = new TcpListener(IPAddress.Loopback, 0); socket.Start();
        return ((IPEndPoint)socket.LocalEndpoint).Port;
    }
}
