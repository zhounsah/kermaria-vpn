using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Channels;
using Kermaria.Agent;

internal static class ReadinessAckLabTests
{
    private static readonly byte[] Id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
    private static readonly byte[] Mac = [2, 0, 0, 0, 0, 1];
    private static readonly byte[] Session = Enumerable.Range(17, 16).Select(i => (byte)i).ToArray();
    private static readonly DriverIdentityLab Identity = new(42, 5, Id, Mac);
    private static readonly FrameBridgeBinding Binding = new(Convert.ToHexString(Id), "org-a", "hub-a", Convert.ToHexString(Session), 5);
    private static readonly AuthorizedSessionProfileLab Profile = new(42, Id, Mac, "org-a", "hub-a", 1, 10);
    private static void Check(bool value, string reason) { if (!value) throw new Exception(reason); }
    private static void Reject<T>(Action action) where T : Exception
    { try { action(); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    private static async Task RejectAsync<T>(Task task) where T : Exception
    { try { await task.WaitAsync(TimeSpan.FromSeconds(4)); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    private static byte[] Wire(ReadinessRequestLab request, ulong deadline = 500, ulong number = 7)
    {
        var result = new byte[80]; "KVL0\u0001\0\0\0"u8.CopyTo(result);
        BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(8), request.Luid);
        BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(16), request.Generation);
        BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(24), request.Epoch);
        request.LeaseNonce.CopyTo(result, 32); request.SessionId.CopyTo(result, 48);
        BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(64), deadline);
        BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(72), number); return result;
    }
    private static void Activate(SessionLeaseProtocolLab lease)
    {
        _ = lease.BeginActivate(SessionLeaseProtocolLab.MaximumTtl);
        var response = new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
        BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), 500); lease.AcceptResponse(response);
    }
    private static void CodecAndLease()
    {
        var request = new ReadinessRequestLab(42, 5, 9, Id, Session);
        var valid = Wire(request);
        using var decoded = ReadinessAckLab.Parse(valid, 80, request, 500);
        Check(decoded.AdmissionNumber == 7, "admission number decoded");
        Array.Clear(valid); decoded.Verify(request, 500, 7); // ACK owns its bytes.
        valid = Wire(request);
        foreach (int offset in new[] { 0, 4, 5, 6, 7, 8, 16, 24, 32, 48, 64, 72 })
        {
            var bad = (byte[])valid.Clone(); bad[offset] ^= 0x80;
            Reject<InvalidDataException>(() => ReadinessAckLab.Parse(bad, 80, request, 500, 7));
        }
        foreach (int length in new[] { 0, 72, 79, 81 })
            Reject<InvalidDataException>(() => ReadinessAckLab.Parse(new byte[length], (uint)length, request, 500));
        Reject<InvalidDataException>(() => ReadinessAckLab.Parse(valid, 79, request, 500));
        Reject<InvalidDataException>(() => ReadinessAckLab.Parse(Wire(request, number: 0), 80, request, 500));
        Reject<InvalidDataException>(() => ReadinessAckLab.Parse(valid, 80, request, 501));
        Reject<InvalidDataException>(() => ReadinessContractLab.RequireAck(valid)); // No negotiated capability.
        using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(Profile, Identity); Activate(lease);
        var candidate = new CandidateEpochLab(9, 5, 500); var snapshot = lease.ReadinessSnapshot(Identity);
        try
        {
            var tuple = request with { LeaseNonce = snapshot.Nonce };
            using var ack = ReadinessAckLab.Parse(Wire(tuple), 80, tuple, 500);
            lease.AcceptReadinessAck(Identity, Binding, candidate, ack);
            lease.AcceptReadinessAck(Identity, Binding, candidate, ack); // Exact repeat is idempotent.
            lease.VerifyReadinessAdmission(Identity, Binding, candidate, ack);
            using var differentNumber = ReadinessAckLab.Parse(Wire(tuple, number: 8), 80, tuple, 500);
            Reject<InvalidDataException>(() => lease.AcceptReadinessAck(Identity, Binding, candidate, differentNumber));
            Reject<InvalidOperationException>(() => lease.VerifyReadinessAdmission(new(42, 6, Id, Mac), Binding, candidate, ack));
            Reject<InvalidDataException>(() => lease.VerifyReadinessAdmission(Identity, Binding with { Session = new string('A', 32) }, candidate, ack));
            Reject<InvalidOperationException>(() => lease.VerifyReadinessAdmission(Identity, Binding with { Hub = "other" }, candidate, ack));
            Reject<InvalidDataException>(() => lease.VerifyReadinessAdmission(Identity, Binding, candidate with { Epoch = 10 }, ack));
            using var otherLease = SessionLeaseProtocolLab.PrepareAfterAdmission(Profile, Identity); Activate(otherLease);
            Reject<InvalidDataException>(() => otherLease.AcceptReadinessAck(Identity, Binding, candidate, ack));
            _ = lease.Revoke();
            Reject<InvalidOperationException>(() => lease.VerifyReadinessAdmission(Identity, Binding, candidate, ack));
        }
        finally { CryptographicOperations.ZeroMemory(snapshot.Nonce); }
        using var renewedLease = SessionLeaseProtocolLab.PrepareAfterAdmission(Profile, Identity); Activate(renewedLease);
        var before = renewedLease.ReadinessSnapshot(Identity);
        try
        {
            var tuple = request with { LeaseNonce = before.Nonce };
            using var ack = ReadinessAckLab.Parse(Wire(tuple), 80, tuple, 500);
            renewedLease.AcceptReadinessAck(Identity, Binding, candidate, ack);
            _ = renewedLease.BeginRenew(SessionLeaseProtocolLab.MaximumTtl);
            Reject<InvalidOperationException>(() => renewedLease.VerifyReadinessAdmission(Identity, Binding, candidate, ack));
            var response = new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
            BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), 501); renewedLease.AcceptResponse(response);
            renewedLease.VerifyReadinessAdmission(Identity, Binding, candidate, ack);
        }
        finally { CryptographicOperations.ZeroMemory(before.Nonce); }
    }
    private static async Task RenewalOverlapAsync()
    {
        using var io = new Io(); using var control = new DriverControlLab(io);
        using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(Profile, Identity);
        control.ActivateLease(lease, SessionLeaseProtocolLab.MaximumTtl);
        var candidate = new CandidateEpochLab(9, 5, 500);
        var snapshot = lease.ReadinessSnapshot(Identity);
        try
        {
            var request = new ReadinessRequestLab(42, 5, 9, snapshot.Nonce, Session);
            using var ack = ReadinessAckLab.Parse(Wire(request), 80, request, 500);
            lease.AcceptReadinessAck(Identity, Binding, candidate, ack);
            control.RegisterPump(lease, Identity, candidate, tx: true);
            _ = lease.BeginRenew(SessionLeaseProtocolLab.MaximumTtl);
            control.ReportPumpPresence(lease, Identity, candidate, tx: true);
            Reject<InvalidOperationException>(() => lease.VerifyReadinessAdmission(Identity, Binding, candidate, ack));
            var pending = lease.VerifyReadinessAdmissionWhenReadyAsync(Identity, Binding, candidate, ack,
                CancellationToken.None).AsTask();
            Check(!pending.IsCompleted, "data advanced while KVR1 was pending");
            var source = new QuicDouble(); var destination = new QuicDouble();
            using var stop = new CancellationTokenSource();
            var frame = new byte[60]; Mac.CopyTo(frame, 6); frame[12] = 8;
            var pump = SessionOrchestratorLab.PumpReadinessDirectionAsync(Binding, source, destination, Mac,
                outgoing: true, stop.Token, () => SessionLeaseProtocolLab.MaximumTtl,
                verifyReadiness: cancellation => lease.VerifyReadinessAdmissionWhenReadyAsync(
                    Identity, Binding, candidate, ack, cancellation));
            await source.Incoming.Writer.WriteAsync(frame);
            await Task.Delay(100);
            Check(!destination.TxReceived.Task.IsCompleted, "TX left during pending KVR1");
            var response = new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
            BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), 501);
            lease.AcceptResponse(response);
            await pending.WaitAsync(TimeSpan.FromSeconds(3));
            await destination.TxReceived.Task.WaitAsync(TimeSpan.FromSeconds(3));
            stop.Cancel(); await RejectAsync<OperationCanceledException>(pump);
            lease.VerifyReadinessSnapshot(Identity, snapshot.Nonce, snapshot.Deadline, presence: true);
            control.ReportPumpPresence(lease, Identity, candidate, tx: true);
            _ = lease.BeginRenew(SessionLeaseProtocolLab.MaximumTtl);
            var revoked = lease.VerifyReadinessAdmissionWhenReadyAsync(Identity, Binding, candidate, ack,
                CancellationToken.None).AsTask();
            _ = lease.Revoke();
            await RejectAsync<InvalidOperationException>(revoked);
            Reject<InvalidOperationException>(() => control.ReportPumpPresence(lease, Identity, candidate, tx: true));
        }
        finally { CryptographicOperations.ZeroMemory(snapshot.Nonce); }
    }
    private static async Task LastTransferFenceAsync()
    {
        var source = new QuicDouble(); var destination = new QuicDouble();
        var frame = new byte[60]; Mac.CopyTo(frame, 6); frame[12] = 8;
        await source.Incoming.Writer.WriteAsync(frame);
        int checks = 0;
        var stages = new List<string>();
        await RejectAsync<InvalidOperationException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(
            Binding, source, destination, Mac, outgoing: true, CancellationToken.None,
            () => SessionLeaseProtocolLab.MaximumTtl,
            verifyReadiness: _ => {
                if (++checks == 3) throw new InvalidOperationException("admission révoquée avant écriture");
                return ValueTask.CompletedTask;
            },
            traceFrame: (stage, _) => stages.Add(stage)));
        Check(checks == 3 && stages.SequenceEqual(["tx_pull_local"]) &&
            !destination.TxReceived.Task.IsCompleted,
            "a frame crossed the final admission fence after revocation");
    }
    private sealed class QuicDouble : ILabFrameEndpoint
    {
        internal readonly Channel<byte[]?> Incoming = Channel.CreateUnbounded<byte[]?>();
        internal readonly TaskCompletionSource TxReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public FrameBridgeBinding Binding => ReadinessAckLabTests.Binding;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token) => await Incoming.Reader.ReadAsync(token);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
        { token.ThrowIfCancellationRequested(); TxReceived.TrySetResult(); return ValueTask.CompletedTask; }
    }
    private sealed class Io : IDriverControlIoLab
    {
        internal byte[]? Nonce;
        internal bool Prepared, Accepted;
        internal bool FailRxPush;
        internal int Tx, Rx, Admits, Revokes, Reservations, Cancellations, PresenceMask, PostRxPresenceMask;
        internal readonly TaskCompletionSource PostRxPresence = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource RxReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly ManualResetEventSlim Revoked = new();
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            if (code == DriverControlLab.ActivateCode)
            {
                Nonce = input.AsSpan(64, 16).ToArray(); "KVR0\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 500); return 16;
            }
            if (code == ReadinessContractLab.QueryIoctl)
            {
                Check(input.Length == 24 && input.AsSpan(8).SequenceEqual(Nonce), "KVE1 other lease");
                "KVE0\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 9);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), 5);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(24), 500); return 32;
            }
            if (code == DriverControlLab.PumpReserveCode)
            {
                Check(input.Length == 56 && input.AsSpan(40).SequenceEqual(Nonce) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(16)) == 42 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(24)) == 5 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(32)) == 9,
                    "KPR1 other lease, generation or epoch");
                Interlocked.Or(ref Reservations, input[8]); return 0;
            }
            if (code == DriverControlLab.PumpPresenceCode)
            {
                Check(input.Length == 56 && input.AsSpan(40).SequenceEqual(Nonce) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(16)) == 42 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(24)) == 5 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(32)) == 9 &&
                    (Reservations & input[8]) != 0, "KPH1 without matching KPR1");
                Interlocked.Or(ref PresenceMask, input[8]);
                if (Volatile.Read(ref Rx) > 0 && (Interlocked.Or(ref PostRxPresenceMask, input[8]) | input[8]) == 3)
                    PostRxPresence.TrySetResult();
                return 0;
            }
            if (code == DriverControlLab.PumpCancelCode)
            { Check(input.Length == 24 && input.AsSpan(8).SequenceEqual(Nonce), "KPC1 other lease"); ++Cancellations; return 0; }
            if (code == ReadinessContractLab.Ioctl)
            {
                Check(Prepared && Reservations == 3 && PresenceMask == 3 && Tx == 0 && Rx == 0 && output!.Length == 80,
                    "KVL1 before both workers observed or data before ACK");
                ++Admits; var tuple = ReadinessContractLab.Parse(input);
                Check(tuple.LeaseNonce.SequenceEqual(Nonce!) && tuple.SessionId.SequenceEqual(Session), "KVL1 other tuple");
                Wire(tuple).CopyTo(output!, 0); return 80;
            }
            if (code == DriverControlLab.RevokeCode)
            { Check(input.AsSpan(8).SequenceEqual(Nonce), "KVX1 other FILE_OBJECT lease"); ++Revokes; Revoked.Set(); return 0; }
            Check(Accepted, "data before typed ACK consumption");
            Check(input.AsSpan(8, 16).SequenceEqual(Id) && BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(40)) == 5,
                "data generation or instance mismatch");
            Check(input.AsSpan(24, 16).SequenceEqual(OrganizationTagLab.ForId("org-a")) &&
                input.AsSpan(0, 4).SequenceEqual("KVK1"u8) && input[4] == 1,
                "data organization or protocol mismatch");
            if (code == DriverFrameEndpointLab.TxPullCode)
            {
                Check(input[5] == 1 && input.Length == DriverProtocolLab.HeaderSize &&
                    BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(48)) == 0,
                    "TX_PULL framing mismatch");
                if (Interlocked.Increment(ref Tx) != 1) return 0;
                var frame = new byte[60]; Mac.CopyTo(frame, 6); frame[12] = 8; frame.CopyTo(output!, 0); return 60;
            }
            if (code == DriverFrameEndpointLab.RxPushCode)
            {
                if (FailRxPush) throw new IOException("RX_PUSH refusé");
                Check(input[5] == 2 && input.Length == DriverProtocolLab.HeaderSize + 60 &&
                    BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(48)) == 60 &&
                    DriverProtocolLab.IsUntaggedAccessFrame(input.AsSpan(DriverProtocolLab.HeaderSize)),
                    "RX_PUSH framing mismatch");
                ++Rx; RxReceived.TrySetResult(); return 0;
            }
            throw new Exception("unexpected IOCTL");
        }
        public void Dispose() { if (Nonce is not null) CryptographicOperations.ZeroMemory(Nonce); Revoked.Dispose(); }
    }
    // Future kernel profile is injected only here, never in the SCM constructor.
    private sealed class AckDouble(DriverControlLab control, Io io, string mode, QuicDouble quic) : IReadinessSessionControlLab
    {
        public CandidateEpochLab QueryCandidate(SessionLeaseProtocolLab lease, DriverIdentityLab identity) => control.QueryReadinessCandidate(lease, identity);
        public void RegisterPump(SessionLeaseProtocolLab lease, DriverIdentityLab identity, CandidateEpochLab candidate, bool tx) =>
            control.RegisterPump(lease, identity, candidate, tx);
        public void ReportPumpPresence(SessionLeaseProtocolLab lease, DriverIdentityLab identity, CandidateEpochLab candidate, bool tx) =>
            control.ReportPumpPresence(lease, identity, candidate, tx);
        public void CancelPumps(ReadOnlySpan<byte> leaseNonce) => control.CancelPumps(leaseNonce);
        public DriverFrameEndpointLab OpenDataEndpoint(DriverIdentityLab identity, FrameBridgeBinding binding) =>
            mode == "other_file" ? new(new Io(), identity, binding.Organization, binding.Hub, binding.Session) : control.OpenDataEndpoint(identity, binding);
        public bool OwnsDataEndpoint(DriverFrameEndpointLab endpoint) => control.OwnsDataEndpoint(endpoint);
        public ReadinessAckLab Admit(SessionLeaseProtocolLab lease, DriverIdentityLab identity, FrameBridgeBinding binding, CandidateEpochLab candidate)
        {
            var snapshot = lease.ReadinessSnapshot(identity); byte[]? input = null; var response = new byte[80];
            try
            {
                input = ReadinessContractLab.Encode(identity.Luid, identity.Generation, candidate.Epoch, snapshot.Nonce, Convert.FromHexString(binding.Session));
                uint count = io.Call(ReadinessContractLab.Ioctl, input, response);
                if (mode == "bad_deadline") response[64] ^= 1;
                var ack = ReadinessAckLab.Parse(response, count, ReadinessContractLab.Parse(input), snapshot.Deadline);
                if (mode == "revoked") control.RevokeLease(lease);
                if (mode == "quic_lost")
                {
                    quic.Incoming.Writer.TryWrite(null);
                    // Return the ACK only after transport loss was actually
                    // observed and KVX1 began; enqueueing EOF alone is not proof.
                    if (!io.Revoked.Wait(TimeSpan.FromSeconds(3))) throw new TimeoutException("loss not observed");
                }
                return ack;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(snapshot.Nonce); CryptographicOperations.ZeroMemory(response);
                if (input is not null) CryptographicOperations.ZeroMemory(input);
            }
        }
    }
    internal static async Task RunAsync()
    {
        CodecAndLease();
        await RenewalOverlapAsync();
        await LastTransferFenceAsync();
        await DataFaultDiagnosticsAsync();
        foreach (string mode in new[] { "valid", "bad_deadline", "other_file", "revoked", "quic_lost", "probe_only" })
        {
            using var io = new Io(); using var control = new DriverControlLab(io);
            using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(Profile, Identity);
            control.ActivateLease(lease, SessionLeaseProtocolLab.MaximumTtl);
            var local = new SessionControlLab(control); var quic = new QuicDouble();
            var readiness = new AckDouble(control, io, mode, quic);
            using var stop = new CancellationTokenSource();
            var frameTraces = new ConcurrentQueue<string>();
            int typedSessions = 0;
            void Report(string text)
            {
                if (text.StartsWith("frame stage=")) frameTraces.Enqueue(text);
                if (text.StartsWith("readiness stage=pumps_reserved ")) io.Prepared = true;
                if (text.StartsWith("readiness stage=acknowledged ")) io.Accepted = true;
            }
            var run = SessionOrchestratorLab.RunReadinessFramesAsync(local, readiness, Identity, Binding, lease,
                quic, stop.Token, () => SessionLeaseProtocolLab.MaximumTtl, Report,
                mode == "probe_only" ? _ => throw new NotSupportedException("probe-only ACK") : null,
                binding => { Check(binding == Binding && !io.Accepted, "identité typée invalide ou hors ordre"); Interlocked.Increment(ref typedSessions); });
            try
            {
                if (mode == "valid")
                {
                    await quic.TxReceived.Task.WaitAsync(TimeSpan.FromSeconds(3));
                    var frame = new byte[60]; Mac.CopyTo(frame, 0); frame[6] = 2; frame[11] = 2; frame[12] = 8;
                    await quic.Incoming.Writer.WriteAsync(frame);
                    await io.RxReceived.Task.WaitAsync(TimeSpan.FromSeconds(3));
                    // Exercise the next KPH1 from BOTH workers after preRead
                    // completed. A successful first RX is not transport loss.
                    await io.PostRxPresence.Task.WaitAsync(TimeSpan.FromSeconds(3));
                    Check(!run.IsCompleted && io.Revokes == 0, "first RX stopped the admitted session");
                    stop.Cancel();
                    await RejectAsync<OperationCanceledException>(run);
                    Check(typedSessions == 1 && io.Accepted && io.Tx >= 1 && io.Rx == 1 && io.Revokes == 1, "typed ACK did not release/drain both model directions");
                    var txFrame = new byte[60]; Mac.CopyTo(txFrame, 6); txFrame[12] = 8;
                    var txHash = Convert.ToHexString(SHA256.HashData(txFrame));
                    var rxHash = Convert.ToHexString(SHA256.HashData(frame));
                    foreach (var stage in new[] { "tx_pull_local", "quic_write_local", "quic_read_local", "rx_push_local" })
                        Check(frameTraces.Any(line => line.Contains("stage=" + stage + " ") &&
                            line.Contains("session=" + Binding.Session + " generation=5 epoch=9 admission=7 ") &&
                            line.Contains("bytes=60 sha256=" + (stage.StartsWith("tx_") || stage == "quic_write_local" ? txHash : rxHash)) &&
                            line.Contains("semantics=local_stage_completion")), "missing bound frame trace " + stage);
                }
                else
                {
                    if (mode is "bad_deadline" or "other_file") await RejectAsync<InvalidDataException>(run);
                    else if (mode == "revoked") await RejectAsync<InvalidOperationException>(run);
                    else if (mode == "probe_only") await RejectAsync<NotSupportedException>(run);
                    else await RejectAsync<IOException>(run);
                    Check(typedSessions == 0 && !io.Accepted && io.Tx == 0 && io.Rx == 0 && io.Revokes >= 1,
                        $"invalid or late ACK mode={mode} accepted={io.Accepted} tx={io.Tx} rx={io.Rx} revoke={io.Revokes}");
                }
            }
            finally { stop.Cancel(); try { await run; } catch { } }
        }
        Console.WriteLine("OK: KVL0 strict, ordre pompes/ACK, KPH1 durant KVR1, TX suspendu jusqu'à KVR0 et révocation terminale (driver/QUIC doublés)");
    }

    private static async Task DataFaultDiagnosticsAsync()
    {
        foreach (string fault in new[] { "mac", "write", "eof" })
        {
            using var io = new Io { FailRxPush = fault == "write" };
            using var control = new DriverControlLab(io);
            using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(Profile, Identity);
            control.ActivateLease(lease, SessionLeaseProtocolLab.MaximumTtl);
            var local = new SessionControlLab(control); var quic = new QuicDouble();
            var reports = new ConcurrentQueue<string>();
            void Report(string value)
            {
                reports.Enqueue(value);
                if (value.StartsWith("readiness stage=pumps_reserved ")) io.Prepared = true;
                if (value.StartsWith("readiness stage=acknowledged ")) io.Accepted = true;
            }
            using var stop = new CancellationTokenSource();
            var run = SessionOrchestratorLab.RunReadinessFramesAsync(local,
                new AckDouble(control, io, "valid", quic), Identity, Binding, lease,
                quic, stop.Token, () => SessionLeaseProtocolLab.MaximumTtl, Report);
            try
            {
                await quic.TxReceived.Task.WaitAsync(TimeSpan.FromSeconds(3));
                var frame = new byte[60]; Mac.CopyTo(frame, 0); frame[6] = 2; frame[12] = 8;
                if (fault == "mac") frame[5] ^= 1;
                await quic.Incoming.Writer.WriteAsync(fault == "eof" ? null : frame);
                if (fault == "mac") await RejectAsync<InvalidDataException>(run);
                else await RejectAsync<IOException>(run);
                var summary = reports.Single(value => value.StartsWith("frames "));
                Check(summary.Contains("rx_errors=1 ") &&
                    summary.Contains("rx_rejected=" + (fault == "mac" ? "1 " : "0 ")) &&
                    summary.Contains("rx_incomplete_local=" + (fault == "eof" ? "0 " : "1 ")) &&
                    summary.Contains("path_errors=1 ") && summary.Contains("loss_remote=not_measured ") &&
                    reports.Any(value => value.StartsWith("session_path_failed error_type=")) &&
                    io.Rx == 0 && io.Revokes == 1,
                    "fault diagnostics or typed failure lost: " + fault + " " + summary);
            }
            finally { stop.Cancel(); try { await run; } catch { } }
        }
        Console.WriteLine("OK: erreurs lecture/écriture, rejet MAC, trames locales incomplètes et cause typée conservés (doubles)");
    }
}
