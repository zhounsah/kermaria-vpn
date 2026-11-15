using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.Agent;

// LAB_ONLY: real QUIC/TLS to a Rust loopback server, exclusively mock IOCTLs.
// No kernel ACK is fabricated and neither SCM nor a driver is opened.
internal static class ServiceIntegration03Tests
{
    private static void Check(bool value, string reason) { if (!value) throw new Exception(reason); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task.WaitAsync(TimeSpan.FromSeconds(5)); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }

    private sealed class Endpoint(FrameBridgeBinding binding, byte[]? frame = null) : ILabFrameEndpoint
    {
        public FrameBridgeBinding Binding { get; set; } = binding;
        internal Action? AfterRead;
        internal bool FailWrite;
        internal bool FailRead;
        // Rejoue indefiniment la meme trame : une pompe sous charge lit sans
        // interruption, c'est la condition qui revele les refus transitoires.
        internal int Repeat;
        // Nombre d'ecritures a refuser avec un code Win32 donne, comme le fait
        // un IOCTL de donnees refuse par le pilote. -1 refuse sans limite.
        internal int RefuseWrites;
        internal int RefuseCode = 170;
        internal int Refused;
        internal readonly TaskCompletionSource Written = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Writes;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
        {
            if (FailRead) throw new IOException("Lecture locale refusée");
            if (frame is null) await Task.Delay(Timeout.Infinite, token);
            var result = frame; if (Repeat > 0) Repeat--; else frame = null; AfterRead?.Invoke(); return result;
        }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> bytes, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (FailWrite) throw new IOException("Écriture locale refusée");
            if (RefuseWrites != 0)
            {
                if (RefuseWrites > 0) RefuseWrites--;
                Interlocked.Increment(ref Refused);
                throw new IOException("IOCTL Kermaria VPN refusé",
                    new System.ComponentModel.Win32Exception(RefuseCode));
            }
            Interlocked.Increment(ref Writes); Written.TrySetResult(); return ValueTask.CompletedTask;
        }
    }

    internal static async Task RunPumpTestsAsync()
    {
        var binding = new FrameBridgeBinding("instance", "org-a", "hub-a", "session", 5);
        byte[] mac = [2, 0, 0, 0, 0, 1];
        byte[] Frame(bool tx)
        {
            var frame = new byte[60]; frame[12] = 8;
            mac.CopyTo(frame, tx ? 6 : 0);
            new byte[] { 2, 0, 0, 0, 0, 2 }.CopyTo(frame, tx ? 0 : 6);
            return frame;
        }
        foreach (bool outgoing in new[] { true, false })
        {
            using var stop = new CancellationTokenSource();
            var source = new Endpoint(binding, Frame(outgoing)); var destination = new Endpoint(binding);
            var events = new List<string>();
            var pump = SessionOrchestratorLab.PumpReadinessDirectionAsync(binding, source, destination, mac, outgoing,
                stop.Token, () => SessionLeaseProtocolLab.MaximumTtl, events.Add);
            await destination.Written.Task.WaitAsync(TimeSpan.FromSeconds(3));
            stop.Cancel(); await Reject<OperationCanceledException>(pump);
            Check(events.SequenceEqual(outgoing ? new[] { "tx_pull", "quic_write" } : new[] { "quic_read", "rx_push" }), "local stage counters");
            Check(destination.Writes == 1, "frame not copied once");
        }
        foreach (string fault in new[] { "tx_mac", "rx_unicast", "vlan", "generation", "session", "expiry", "write", "read" })
        {
            bool outgoing = fault != "rx_unicast";
            var frame = Frame(outgoing);
            if (fault == "tx_mac") frame[11] ^= 1;
            if (fault == "rx_unicast") frame[5] ^= 1;
            if (fault == "vlan") { frame[12] = 0x81; frame[13] = 0; }
            var source = new Endpoint(binding, frame) { FailRead = fault == "read" };
            var destination = new Endpoint(binding) { FailWrite = fault == "write" };
            if (fault == "generation") source.AfterRead = () => source.Binding = binding with { Generation = 6 };
            if (fault == "session") source.AfterRead = () => source.Binding = binding with { Session = "other" };
            int clockReads = 0; var stages = new List<string>();
            ulong Ttl() { if (fault == "expiry" && ++clockReads == 2) throw new AuthenticationException("Expired"); return SessionLeaseProtocolLab.MaximumTtl; }
            var task = SessionOrchestratorLab.PumpReadinessDirectionAsync(binding, source, destination, mac,
                outgoing, CancellationToken.None, Ttl, stages.Add);
            if (fault == "expiry") await Reject<AuthenticationException>(task);
            else if (fault is "write" or "read") await Reject<IOException>(task);
            else await Reject<InvalidDataException>(task);
            Check(destination.Writes == 0 && !stages.Contains("quic_write") && !stages.Contains("rx_push"), "failure counted as local write");
            var direction = outgoing ? "tx" : "rx";
            var stage = fault == "expiry" ? "admission" : fault is "read" or "write" ? fault : "validation";
            Check(stages.Count(value => value == direction + "_" + stage + "_error") == 1 &&
                stages.Count(value => value == direction + "_incomplete") == (fault == "read" ? 0 : 1),
                "failure stage or incomplete-local counter incorrect: " + fault);
        }
        // Cancellation after a completed read retains a local incomplete frame,
        // with no failed write and no assertion about remote delivery.
        using (var stop = new CancellationTokenSource())
        {
            var source = new Endpoint(binding, Frame(true)) { AfterRead = stop.Cancel };
            var destination = new Endpoint(binding); var events = new List<string>();
            await Reject<OperationCanceledException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(
                binding, source, destination, mac, true, stop.Token,
                () => SessionLeaseProtocolLab.MaximumTtl, events.Add));
            Check(events.SequenceEqual(new[] { "tx_pull", "tx_incomplete" }) && destination.Writes == 0,
                "cancelled frame reported as an error or successful write");
        }
        // Broadcast and multicast remain valid for ARP/IPv6; access VLAN tags do not.
        foreach (byte first in new byte[] { 0xff, 0x33 })
        {
            var frame = Frame(false); frame[0] = first;
            using var stop = new CancellationTokenSource();
            var destination = new Endpoint(binding);
            var run = SessionOrchestratorLab.PumpReadinessDirectionAsync(binding, new Endpoint(binding, frame), destination,
                mac, false, stop.Token, () => SessionLeaseProtocolLab.MaximumTtl);
            await destination.Written.Task.WaitAsync(TimeSpan.FromSeconds(3)); stop.Cancel(); await Reject<OperationCanceledException>(run);
        }
        await RunRxRefusalTestsAsync(binding, mac, Frame(false));
        await RunCandidateTestsAsync();
        Console.WriteLine("OK: pompes readiness MAC TX/RX, VLAN access, génération/session, expiration et compteurs des étapes locales (doubles)");
    }

    // Seuls les statuts de disponibilité ont une tolérance bornée.
    // Un refus d'autorisation noyau est terminal, même si l'admission locale
    // et le TTL restent valides.
    private static async Task RunRxRefusalTestsAsync(FrameBridgeBinding binding, byte[] mac, byte[] frame)
    {
        foreach (int code in new[] { 21, 170 })
        {
            using var stop = new CancellationTokenSource();
            var source = new Endpoint(binding, frame) { Repeat = 8 };
            var destination = new Endpoint(binding) { RefuseWrites = 1, RefuseCode = code };
            var events = new List<string>();
            var pump = SessionOrchestratorLab.PumpReadinessDirectionAsync(binding, source, destination, mac, false,
                stop.Token, () => SessionLeaseProtocolLab.MaximumTtl, events.Add);
            await destination.Written.Task.WaitAsync(TimeSpan.FromSeconds(5));
            stop.Cancel(); await Reject<OperationCanceledException>(pump);
            Check(destination.Refused == 1 && destination.Writes >= 1, "refus isolé non absorbé, code " + code);
            Check(events.Contains("rx_push_refused") && events.Contains("rx_push"), "refus isolé non journalisé, code " + code);
            Check(!events.Contains("rx_push_refused_persistant"), "refus isolé déclaré durable, code " + code);
        }
        {
            var source = new Endpoint(binding, frame) { Repeat = 8 };
            var destination = new Endpoint(binding) { RefuseWrites = 1, RefuseCode = 5 };
            var events = new List<string>();
            await Reject<IOException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(binding, source, destination,
                mac, false, CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl, events.Add,
                verifyReadiness: _ => ValueTask.CompletedTask));
            Check(destination.Refused == 1 && destination.Writes == 0 && !events.Contains("rx_push_refused"),
                "ACCESS_DENIED RX toléré malgré une admission locale valide");
            Check(events.Contains("rx_write_error"), "refus de sécurité RX non terminal");
        }
        {
            var source = new Endpoint(binding, frame) { Repeat = 8 };
            var destination = new Endpoint(binding) { RefuseWrites = -1 };
            var events = new List<string>();
            await Reject<IOException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(binding, source, destination,
                mac, false, CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl, events.Add,
                maximumConsecutiveRefusals: 4));
            Check(destination.Refused == 4 && destination.Writes == 0, "borne de refus non respectée");
            Check(events.Count(value => value == "rx_push_refused") == 4 &&
                events.Count(value => value == "rx_push_refused_persistant") == 1, "refus durable non journalisé");
        }
        {
            var source = new Endpoint(binding, frame) { Repeat = 8 };
            var destination = new Endpoint(binding) { RefuseWrites = -1 };
            int lectures = 0;
            ulong Ttl()
            {
                if (++lectures > 4) throw new AuthenticationException("Admission expirée");
                return SessionLeaseProtocolLab.MaximumTtl;
            }
            await Reject<AuthenticationException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(binding, source,
                destination, mac, false, CancellationToken.None, Ttl, null, maximumConsecutiveRefusals: 1000));
            Check(destination.Writes == 0, "trame écrite après expiration de l'admission");
        }
        {
            var source = new Endpoint(binding, frame) { Repeat = 8 };
            var destination = new Endpoint(binding) { FailWrite = true };
            await Reject<IOException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(binding, source, destination,
                mac, false, CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl));
            Check(destination.Writes == 0, "écriture comptée malgré le refus");
        }
        foreach (int code in new[] { 5, 170 })
        {
            var tx = new byte[frame.Length]; frame.CopyTo(tx, 0);
            mac.CopyTo(tx, 6); new byte[] { 2, 0, 0, 0, 0, 2 }.CopyTo(tx, 0);
            var source = new Endpoint(binding, tx) { Repeat = 8 };
            var destination = new Endpoint(binding) { RefuseWrites = -1, RefuseCode = code };
            await Reject<IOException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(binding, source, destination,
                mac, true, CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl));
            Check(destination.Refused == 1, "refus TX absorbé alors qu'il doit être terminal");
        }
        Check(!SessionOrchestratorLab.IsRetryableDriverRefusal(new IOException("sans cause")),
            "refus sans cause jugé transitoire");
        Check(!SessionOrchestratorLab.IsRetryableDriverRefusal(
            new IOException("autre", new System.ComponentModel.Win32Exception(87))),
            "code Win32 arbitraire jugé transitoire");
        Check(!SessionOrchestratorLab.IsRetryableDriverRefusal(
            new IOException("sécurité", new System.ComponentModel.Win32Exception(5))),
            "ACCESS_DENIED jugé transitoire");
        Console.WriteLine("OK : ACCESS_DENIED RX terminal dès le premier refus ; disponibilité RX bornée, refus TX terminal (doubles).");
    }

    private sealed class CandidateControl(CandidateEpochLab candidate) : IReadinessSessionControlLab
    {
        public CandidateEpochLab QueryCandidate(SessionLeaseProtocolLab lease, DriverIdentityLab identity) => candidate;
        public void RegisterPump(SessionLeaseProtocolLab lease, DriverIdentityLab identity, CandidateEpochLab value, bool tx) =>
            throw new Exception("pump after invalid candidate");
        public void ReportPumpPresence(SessionLeaseProtocolLab lease, DriverIdentityLab identity, CandidateEpochLab value, bool tx) =>
            throw new Exception("presence after invalid candidate");
        public void CancelPumps(ReadOnlySpan<byte> leaseNonce) =>
            throw new Exception("cancel after invalid candidate");
        public ReadinessAckLab Admit(SessionLeaseProtocolLab lease, DriverIdentityLab identity, FrameBridgeBinding binding, CandidateEpochLab value) =>
            throw new Exception("KVL1 after invalid candidate");
        public bool OwnsDataEndpoint(DriverFrameEndpointLab endpoint) => false;
        public DriverFrameEndpointLab OpenDataEndpoint(DriverIdentityLab identity, FrameBridgeBinding binding) =>
            throw new Exception("endpoint after invalid candidate");
    }
    private static async Task RunCandidateTestsAsync()
    {
        byte[] id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var identity = new DriverIdentityLab(42, 5, id, [2, 0, 0, 0, 0, 1]);
        var profile = new AuthorizedSessionProfileLab(42, id, identity.Mac.ToArray(), "org-a", "hub-a", 1, 10);
        var binding = new FrameBridgeBinding(Convert.ToHexString(id), "org-a", "hub-a", new string('1', 32), 5);
        foreach (var candidate in new[] { new CandidateEpochLab(0, 5, 500), new CandidateEpochLab(9, 6, 500), new CandidateEpochLab(9, 5, 501) })
        {
            var io = new Io(identity, noAck: true);
            using var local = new SessionControlLab(new DriverControlLab(io));
            using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, identity);
            local.ActivateLease(lease, SessionLeaseProtocolLab.MaximumTtl);
            await Reject<InvalidDataException>(SessionOrchestratorLab.RunReadinessFramesAsync(local, new CandidateControl(candidate),
                identity, binding, lease, new Endpoint(binding), CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl));
            Check(io.Revokes == 1 && io.DataCalls == 0, "invalid candidate not revoked");
        }
        // A failing diagnostic sink must not abandon workers or the control handle.
        {
            var io = new Io(identity, noAck: true) { ExpectedSession = Convert.FromHexString(binding.Session) };
            using var local = new SessionControlLab(new DriverControlLab(io));
            using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, identity);
            local.ActivateLease(lease, SessionLeaseProtocolLab.MaximumTtl);
            await Reject<NotSupportedException>(SessionOrchestratorLab.RunReadinessFramesAsync(local, local,
                identity, binding, lease, new Endpoint(binding), CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl,
                _ => throw new IOException("journal indisponible")));
            Check(io.Revokes == 1 && io.DataCalls == 0, "diagnostic failure interrupted rundown");
        }
    }

    private sealed class Gate : IKernelReadinessGateLab, IKernelRecoveryFenceLab
    {
        // Test injection only, to reach the existing KVL1 rejection.
        public void RequireProtocol() { }
        public void RequireCapability() { }
        public void RequireAvailable(FrameBridgeBinding binding) { }
        public DriverIdentityLab ReconcileAndBind(ISessionControlLab control, DriverIdentityLab identity) => control.BindIdentity(identity.Luid);
    }
    private sealed class Io(DriverIdentityLab identity, bool noAck) : IDriverControlIoLab
    {
        private byte[]? nonce;
        internal byte[]? ExpectedSession;
        internal int DataCalls, Queries, Admits, Revokes, Reservations, Cancellations, PresenceMask;
        internal bool Disposed;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            Check(!Disposed, "IOCTL after close");
            if (code == DriverControlLab.CapsCode)
            { "KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8.CopyTo(output!); return 16; }
            if (code == DriverControlLab.IdentityCode)
            {
                "KVO2\u0002\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), identity.Luid);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), identity.Generation);
                identity.InstanceId.Span.CopyTo(output.AsSpan(24)); identity.Mac.Span.CopyTo(output.AsSpan(40)); return 48;
            }
            if (code == DriverControlLab.BindCode) return 0;
            if (code == DriverControlLab.ActivateCode)
            {
                Check(input.Length == 88 && input.AsSpan(40, 6).SequenceEqual(identity.Mac.Span), "KVA1 identity");
                nonce = input.AsSpan(64, 16).ToArray();
                "KVR0\u0001\0\0\0"u8.CopyTo(output!); BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 500); return 16;
            }
            if (code == ReadinessContractLab.QueryIoctl)
            {
                ++Queries; Check(input.Length == 24 && output!.Length == 32 && input.AsSpan(8).SequenceEqual(nonce), "KVE1 lease");
                "KVE0\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 9);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), identity.Generation);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(24), 500); return 32;
            }
            if (code == DriverControlLab.PumpReserveCode)
            {
                Check(input.Length == 56 && input.AsSpan(40).SequenceEqual(nonce) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(24)) == identity.Generation &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(32)) == 9, "KPR1 tuple");
                Interlocked.Or(ref Reservations, input[8]); return 0;
            }
            if (code == DriverControlLab.PumpPresenceCode)
            { Check(input.Length == 56 && input.AsSpan(40).SequenceEqual(nonce) &&
                (Reservations & input[8]) != 0, "KPH1 without KPR1");
              Interlocked.Or(ref PresenceMask, input[8]); return 0; }
            if (code == DriverControlLab.PumpCancelCode)
            { Check(input.Length == 24 && input.AsSpan(8).SequenceEqual(nonce), "KPC1 nonce"); ++Cancellations; return 0; }
            if (code == ReadinessContractLab.Ioctl)
            {
                Check(Reservations == 3 && PresenceMask == 3, "KVL1 before workers observed");
                ++Admits; Check(input.Length == 72 && output is null, "KVL1 size");
                var request = ReadinessContractLab.Parse(input);
                Check(request.SessionId.SequenceEqual(ExpectedSession!) && request.LeaseNonce.SequenceEqual(nonce!) &&
                    request.Luid == identity.Luid && request.Generation == identity.Generation && request.Epoch == 9, "KVL1 real KVP3 binding");
                if (noAck) return 0;
                throw new IOException("KVL1 refus simulé du noyau courant");
            }
            if (code == DriverControlLab.RevokeCode)
            { ++Revokes; Check(input.AsSpan(8).SequenceEqual(nonce), "KVX1 other lease"); return 0; }
            if (code == DriverFrameEndpointLab.TxPullCode || code == DriverFrameEndpointLab.RxPushCode)
            { ++DataCalls; throw new Exception("data without ACK"); }
            throw new Exception("unexpected IOCTL");
        }
        public void Dispose() { Disposed = true; if (nonce is not null) CryptographicOperations.ZeroMemory(nonce); }
    }

    internal static async Task RunRealLocalAsync(string directory, int port, bool noAck, bool lossOnly = false)
    {
        using var root = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(directory, "ca.der"));
        using var publicClient = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(directory, "clientA.der"));
        // Schannel requires a named user key. Do not import into a cert store.
        using var rsa = RSA.Create();
        byte[] privateKey = File.ReadAllBytes(Path.Combine(directory, "clientA.key.der"));
        try { rsa.ImportPkcs8PrivateKey(privateKey, out _); }
        finally { CryptographicOperations.ZeroMemory(privateKey); }
        using var temporary = publicClient.CopyWithPrivateKey(rsa);
        byte[] pfx = temporary.Export(X509ContentType.Pkcs12);
        X509Certificate2 client;
        try { client = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
        try
        {
            byte[] id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
            byte[] mac = [0x7e, 0x40, 0x3c, 0xaf, 0x22, 0x8e];
            var identity = new DriverIdentityLab(42, 5, id, mac);
            var profile = new AuthorizedSessionProfileLab(42, id, mac, "lab-org", "lab", 1, 10);
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback, 0), new(IPAddress.Loopback, port),
                "kvp-p10-server.lab.invalid", root, client, new("pending", "lab-org", "lab", "pending", 1));
            if (lossOnly)
            {
                await RunRealLossAsync(profile, identity, options);
                return;
            }
            var io = new Io(identity, noAck); var control = new SessionControlLab(new DriverControlLab(io));
            var reports = new List<string>(); var gate = new Gate();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var run = SessionOrchestratorLab.RunCoreAsync(profile, options, () => control,
                async (config, token) => await QuicTransportLab.ConnectQuicV3Async(config, token), deadline.Token,
                verifyAdmission: (transport, actualProfile, bound, requested) =>
                {
                    var binding = SessionOrchestratorLab.VerifyRealAdmission(transport, actualProfile, bound, requested);
                    var admission = ((QuicTransportLab)transport).AdmissionV3!;
                    Check(admission.Port == 1 && admission.Vlan == 10, "real port/VLAN");
                    foreach (var wrong in new[] {
                        new AuthorizedSessionProfileLab(42, id, mac, "lab-org", "lab", 2, 10),
                        new AuthorizedSessionProfileLab(42, id, mac, "lab-org", "lab", 1, 11) })
                    {
                        bool rejected = false;
                        try { SessionOrchestratorLab.VerifyRealAdmission(transport, wrong, bound, requested); }
                        catch (AuthenticationException) { rejected = true; }
                        Check(rejected, "real wrong port/VLAN accepted");
                    }
                    io.ExpectedSession = admission.SessionId.ToArray();
                    return binding;
                },
                runFrames: (local, bound, binding, transport, lease, token) =>
                    SessionOrchestratorLab.RunRealFramesAsync(local, bound, binding, transport, lease, token, reports.Add),
                kernelReadiness: gate, recoveryFence: gate, ownership: new SessionOwnershipGuardLab());
            if (noAck) await Reject<NotSupportedException>(run);
            else await Reject<IOException>(run);
            Check(io.Queries == 1 && io.Admits == 1 && io.Revokes == 2 && io.DataCalls == 0 && io.Disposed, "readiness/revoke lifecycle");
            Check(reports.Any(s => s.StartsWith("readiness stage=pumps_reserved ")) &&
                !reports.Any(s => s.StartsWith("readiness stage=acknowledged ")), "pump readiness ordering");
            Check(reports.Any(s => s.Contains("tx_pull=0 quic_write=0 quic_read=0 rx_push=0 delivery_remote=not_measured")), "stage counters absent");
            foreach (var line in reports) Console.WriteLine(line);
            Console.WriteLine($"PASS QUIC/TLS1.3/mTLS/KVP3 Rust loopback, MAC/port/VLAN et session réels → KVE1/KVL1 sur doubles, mode={(noAck ? "success_without_ack" : "denied")}, zéro TX/RX, deux KVX1, fermeture complète");
        }
        finally
        {
            try
            {
                using var key = client.GetRSAPrivateKey();
                if (key is RSACng cng) cng.Key.Delete();
                else throw new InvalidOperationException("Nettoyage clé CNG impossible");
            }
            finally { client.Dispose(); }
        }
    }

    private static async Task RunRealLossAsync(AuthorizedSessionProfileLab profile, DriverIdentityLab identity,
        QuicTransportOptionsLab options)
    {
        var io = new Io(identity, noAck: false); var control = new SessionControlLab(new DriverControlLab(io));
        var owner = new SessionOwnershipGuardLab(); var gate = new Gate();
        QuicTransportLab? transport = null;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var run = SessionOrchestratorLab.RunCoreAsync(profile, options, () => control,
            async (config, token) => transport = await QuicTransportLab.ConnectQuicV3Async(config, token), deadline.Token,
            verifyAdmission: SessionOrchestratorLab.VerifyRealAdmission,
            // Observe peer loss only. No readiness, ACK or frame write is injected.
            runFrames: async (_, _, _, actual, _, token) =>
            {
                _ = await ((QuicTransportLab)actual).ReadAsync(token);
                throw new Exception("Unexpected frame from idle server");
            }, kernelReadiness: gate, recoveryFence: gate, ownership: owner);
        Exception? loss = null;
        try { await run.WaitAsync(TimeSpan.FromSeconds(15)); }
        catch (IOException error) { loss = error; }
        Check(loss is not null && !deadline.IsCancellationRequested, "loss not observed from remote policy expiration");
        Check(io.Revokes == 1 && io.DataCalls == 0 && io.Admits == 0 && io.Queries == 0 && io.Disposed,
            "remote loss did not complete KVX1 and cleanup without data");
        var first = transport!.DisposeAsync().AsTask(); var second = transport.DisposeAsync().AsTask();
        Check(ReferenceEquals(first, second) && first.IsCompletedSuccessfully, "real transport disposal completion not shared");
        await Reject<ObjectDisposedException>(transport.WriteAsync(new byte[60], CancellationToken.None).AsTask());
        var nextIo = new Io(identity, noAck: false); bool connectedAgain = false;
        await Reject<NotSupportedException>(SessionOrchestratorLab.RunCoreAsync(profile, options,
            () => new SessionControlLab(new DriverControlLab(nextIo)),
            (_, _) => { connectedAgain = true; throw new Exception("reconnected without recovery fence"); },
            CancellationToken.None, kernelReadiness: gate, recoveryFence: new UnavailableKernelRecoveryFenceLab(), ownership: owner));
        Check(!connectedAgain && nextIo.Disposed && nextIo.Revokes == 0, "recovery fence allowed retry after real loss");
        Console.WriteLine($"PASS perte QUIC réelle par expiration politique Rust, erreur={loss!.GetType().Name}, KVX1=1 simulé, drainage/Dispose partagés terminés, TX/RX=0, reconnexion refusée avant réseau par recovery fence");
    }
}
