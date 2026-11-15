using System.Buffers.Binary;
using System.IO;
using Kermaria.Agent;

internal static class DriverControlLabTests
{
    private sealed class FakeIo : IDriverControlIoLab
    {
        internal bool Disposed;
        internal int Mode;
        internal int Queries, IdentityQueries, Binds, Activations, Renewals, Revocations;
        internal int EpochQueries, ReadinessCalls;
        internal bool ReadinessCapable;
        internal byte[]? ActiveNonce;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            if (Disposed) throw new ObjectDisposedException(nameof(FakeIo));
            if (code == DriverControlLab.CapsCode)
            {
                Check(input.AsSpan().SequenceEqual("KVQ1\u0001\0\0\0"u8) && output?.Length == 16, "caps request");
                "KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8.CopyTo(output!);
                if (ReadinessCapable) output![8] = 1;
                if (Mode == 1) output![0] = (byte)'X';
                return Mode == 2 ? 15u : 16u;
            }
            if (code == DriverControlLab.QueryCode)
            {
                ++Queries;
                Check(input.Length == 16 && input.AsSpan(0, 8).SequenceEqual("KVI1\u0001\0\0\0"u8) &&
                    output?.Length == 24, "query request");
                "KVO1\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8),
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(8)) + (Mode == 3 ? 1UL : 0UL));
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), Mode == 4 ? 0UL : 0x1234UL);
                return 24;
            }
            if (code == DriverControlLab.IdentityCode)
            {
                ++IdentityQueries;
                Check(input.Length == 16 && input.AsSpan(0, 8).SequenceEqual("KVI2\u0002\0\0\0"u8) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(8)) == 42 && output?.Length == 48,
                    "identity request");
                var bytes = output!;
                "KVO2\u0002\0\0\0"u8.CopyTo(bytes);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(8), 42);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(16), Mode == 10 ? 0UL : 0x1234UL);
                for (var i = 0; i < 16; ++i) bytes[24 + i] = Mode == 7 ? (byte)0 : (byte)(i + 1);
                bytes[40] = Mode is 23 or 24 ? (byte)0 : Mode == 8 ? (byte)1 : (byte)2;
                bytes[45] = Mode == 24 ? (byte)0 : (byte)1;
                if (Mode == 6) bytes[0] = (byte)'X';
                if (Mode == 9) bytes[47] = 1;
                return 48;
            }
            if (code == DriverControlLab.BindCode)
            {
                ++Binds;
                Check(input.Length == 24 && input.AsSpan(0, 8).SequenceEqual("KVB1\u0001\0\0\0"u8) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(8)) == 42 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(16)) == 0x1234 && output is null,
                    "bind request");
                if (Mode == 5) throw new IOException("driver denied bind");
                return 999; // Windows does not define bytesReturned for a no-output IOCTL.
            }
            if (code == DriverControlLab.RecoverBindCode)
            {
                Check(input.Length == 24 && input.AsSpan(0, 8).SequenceEqual("KVB2\u0002\0\0\0"u8) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(8)) == 42 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(16)) == 0x1234 && output?.Length == 48,
                    "recovery bind request");
                var bytes = output!;
                "KBR0\u0001\0\0\0"u8.CopyTo(bytes);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(8), 42);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(16), Mode == 20 ? 0x1235UL : 0x1234UL);
                for (var i = 0; i < 16; ++i) bytes[24 + i] = (byte)(i + 1);
                bytes[40] = 2; bytes[45] = 1;
                if (Mode == 21) bytes[47] = 1;
                return Mode == 22 ? 47u : 48u;
            }
            if (code == DriverControlLab.ActivateCode)
            {
                ++Activations;
                Check(input.Length == 88 && input.AsSpan(0, 8).SequenceEqual("KVA1\u0001\0\0\0"u8) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(8)) == 42 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(16)) == 0x1234 &&
                    input.AsSpan(24, 16).SequenceEqual(Enumerable.Range(1, 16).Select(i => (byte)i).ToArray()) &&
                    input.AsSpan(40, 6).SequenceEqual(new byte[] { 2, 0, 0, 0, 0, 1 }) &&
                    input.AsSpan(48, 16).SequenceEqual(OrganizationTagLab.ForId("org-a")) &&
                    input.AsSpan(64, 16).ToArray().Any(b => b != 0) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(80)) == SessionLeaseProtocolLab.MinimumTtl &&
                    output?.Length == 16, "activation request");
                if (Mode == 13) throw new IOException("ambiguous activation");
                ActiveNonce = input.AsSpan(64,16).ToArray();
                var bytes = output!; "KVR0\u0001\0\0\0"u8.CopyTo(bytes);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(8), 500);
                if (Mode == 12) bytes[0] = (byte)'X';
                return Mode == 11 ? 15u : 16u;
            }
            if (code == ReadinessContractLab.QueryIoctl)
            {
                ++EpochQueries;
                Check(input.Length == 24 && input.AsSpan(0,8).SequenceEqual("KVE1\u0001\0\0\0"u8) &&
                    ActiveNonce is not null && input.AsSpan(8).SequenceEqual(ActiveNonce) && output?.Length == 32, "KVE1 request");
                "KVE0\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), Mode == 15 ? 0UL : 9UL);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), Mode == 14 ? 0x1235UL : 0x1234UL);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(24), Mode == 16 ? 501UL : 500UL);
                return Mode == 17 ? 31u : 32u;
            }
            if (code == ReadinessContractLab.Ioctl)
            {
                ++ReadinessCalls;
                var request = ReadinessContractLab.Parse(input);
                Check(request.Luid == 42 && request.Generation == 0x1234 && request.Epoch == 9 &&
                    ActiveNonce is not null && request.LeaseNonce.SequenceEqual(ActiveNonce) &&
                    request.SessionId.SequenceEqual(Enumerable.Range(17,16).Select(i => (byte)i)), "KVL1 request");
                if (Mode == 20)
                {
                    Check(output?.Length == 80, "KVL0 output buffer missing");
                    "KVL0\u0001\0\0\0"u8.CopyTo(output);
                    BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(8), request.Luid);
                    BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), request.Generation);
                    BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(24), request.Epoch);
                    request.LeaseNonce.CopyTo(output!,32); request.SessionId.CopyTo(output!,48);
                    BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(64),500);
                    BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(72),7);
                    return 80;
                }
                if (Mode != 19) throw new IOException("KVL1 denied");
                return 0; // Empty success is not an ACK.
            }
            if (code == DriverControlLab.RenewCode)
            {
                ++Renewals;
                Check(input.Length == 40 && input.AsSpan(0, 8).SequenceEqual("KVR1\u0001\0\0\0"u8) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(24)) == 500 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(32)) == SessionLeaseProtocolLab.MaximumTtl &&
                    output?.Length == 16, "renewal request");
                var bytes = output!; "KVR0\u0001\0\0\0"u8.CopyTo(bytes);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(8), 501);
                return 16;
            }
            if (code == DriverControlLab.RevokeCode)
            {
                ++Revocations;
                Check(input.Length == 24 && input.AsSpan(0, 8).SequenceEqual("KVX1\u0001\0\0\0"u8) &&
                    input.AsSpan(8, 16).ToArray().Any(b => b != 0) && output is null, "revoke request");
                return 999; // No output: Win32 bytesReturned is ignored.
            }
            throw new Exception("Unexpected IOCTL");
        }
        public void Dispose() => Disposed = true;
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static void Reject<T>(Action action) where T : Exception
    {
        try { action(); } catch (T) { return; }
        throw new Exception("Expected " + typeof(T).Name);
    }
    internal static void Run()
    {
        Check(((DriverControlLab.BindCode >> 14) & 3) == 2, "BIND needs write access");
        var io = new FakeIo();
        using var control = new DriverControlLab(io);
        control.VerifyCapabilities();
        Check(control.QueryInstance(42) == new DriverInstanceLab(42, 0x1234), "query result");
        Check(control.BindInstance(42) == new DriverInstanceLab(42, 0x1234) &&
            io.Queries == 2 && io.Binds == 1, "bind must use fresh query");
        Reject<ArgumentOutOfRangeException>(() => control.QueryInstance(0));
        io.Mode = 1; Reject<InvalidDataException>(control.VerifyCapabilities);
        io.Mode = 2; Reject<InvalidDataException>(control.VerifyCapabilities);
        io.Mode = 3; Reject<InvalidDataException>(() => control.QueryInstance(42));
        io.Mode = 4; Reject<InvalidDataException>(() => control.BindInstance(42));
        io.Mode = 5; Reject<IOException>(() => control.BindInstance(42));
        var identityIo = new FakeIo();
        using var identityControl = new DriverControlLab(identityIo);
        var identity = identityControl.QueryIdentity(42);
        Check(identity.Luid == 42 && identity.Generation == 0x1234 &&
            identity.InstanceId.Span.SequenceEqual(Enumerable.Range(1, 16).Select(i => (byte)i).ToArray()) &&
            identity.Mac.Span.SequenceEqual(new byte[] { 2, 0, 0, 0, 0, 1 }), "identity response");
        identityIo.Mode = 23;
        Check(identityControl.QueryIdentity(42).Mac.Span.SequenceEqual(new byte[] { 0, 0, 0, 0, 0, 1 }),
            "explicit nonzero unicast MAC must not require the U/L bit");
        identityIo.Mode = 0;
        Check(identityControl.BindIdentity(42).Generation == 0x1234 &&
            identityIo.IdentityQueries == 3 && identityIo.Binds == 1, "identity bind needs fresh query");
        Check(identityControl.RecoverBindIdentity(identity).Generation == identity.Generation, "KVB2 recovery response");
        foreach (var mode in new[] { 20, 21, 22 })
        {
            identityIo.Mode = mode;
            Reject<InvalidDataException>(() => identityControl.RecoverBindIdentity(identity));
        }
        identityIo.Mode = 0;
        var frameBinding = new FrameBridgeBinding(Convert.ToHexString(identity.InstanceId.Span),
            "org-a", "hub", "session", identity.Generation);
        var endpoint = identityControl.OpenDataEndpoint(identity, frameBinding);
        Check(endpoint.Binding == frameBinding, "data endpoint lost PnP binding");
        endpoint.DisposeAsync().GetAwaiter().GetResult();
        Reject<InvalidDataException>(() => identityControl.OpenDataEndpoint(identity,
            frameBinding with { Generation = identity.Generation + 1 }));
        Reject<InvalidDataException>(() => identityControl.OpenDataEndpoint(identity,
            frameBinding with { Instance = "wrong" }));
        foreach (var mode in new[] { 6, 7, 8, 9, 10, 24 })
        {
            identityIo.Mode = mode;
            Reject<InvalidDataException>(() => identityControl.QueryIdentity(42));
        }
        Check(((DriverControlLab.IdentityCode >> 14) & 3) == 1, "identity query needs read access");
        var leaseIo = new FakeIo();
        using var leaseControl = new DriverControlLab(leaseIo);
        var leaseProfile = new AuthorizedSessionProfileLab(42,
            Enumerable.Range(1, 16).Select(i => (byte)i).ToArray(), [2, 0, 0, 0, 0, 1], "org-a", "hub");
        var leaseIdentity = new DriverIdentityLab(42, 0x1234, Enumerable.Range(1, 16).Select(i => (byte)i).ToArray(), [2, 0, 0, 0, 0, 1]);
        using (var candidateLease = SessionLeaseProtocolLab.PrepareAfterAdmission(leaseProfile, leaseIdentity))
        {
            Reject<InvalidOperationException>(() => leaseControl.QueryReadinessCandidate(candidateLease, leaseIdentity));
            leaseControl.ActivateLease(candidateLease, SessionLeaseProtocolLab.MinimumTtl);
            foreach (int mode in new[] { 14, 15, 16, 17 })
            { leaseIo.Mode = mode; Reject<InvalidDataException>(() => leaseControl.QueryReadinessCandidate(candidateLease, leaseIdentity)); }
            leaseIo.Mode = 0;
            var candidate = leaseControl.QueryReadinessCandidate(candidateLease, leaseIdentity);
            var candidateBinding = new FrameBridgeBinding(Convert.ToHexString(leaseIdentity.InstanceId.Span),
                "org-a", "hub", Convert.ToHexString(Enumerable.Range(17,16).Select(i => (byte)i).ToArray()), leaseIdentity.Generation);
            Reject<NotSupportedException>(() => leaseControl.SubmitReadiness(candidateLease, leaseIdentity, candidateBinding, candidate));
            leaseIo.ReadinessCapable = true; leaseControl.VerifyCapabilities();
            Reject<IOException>(() => leaseControl.SubmitReadiness(candidateLease, leaseIdentity, candidateBinding, candidate));
            leaseIo.Mode = 19;
            Reject<InvalidDataException>(() => leaseControl.SubmitReadiness(candidateLease, leaseIdentity, candidateBinding, candidate));
            leaseIo.Mode = 20;
            using (var ack = leaseControl.SubmitReadiness(candidateLease, leaseIdentity, candidateBinding, candidate))
            {
                candidateLease.AcceptReadinessAck(leaseIdentity,candidateBinding,candidate,ack);
                candidateLease.VerifyReadinessAdmission(leaseIdentity,candidateBinding,candidate,ack);
            }
            Check(leaseIo.ReadinessCalls == 3, "KVL0 was not decoded after two refusals");
            leaseControl.RevokeLease(candidateLease);
            Reject<InvalidOperationException>(() => leaseControl.QueryReadinessCandidate(candidateLease, leaseIdentity));
        }
        leaseIo = new FakeIo();
        using var freshControl = new DriverControlLab(leaseIo);
        using (var proposal = SessionLeaseProtocolLab.PrepareAfterAdmission(leaseProfile,
            new DriverIdentityLab(42, 0x1234, Enumerable.Range(1, 16).Select(i => (byte)i).ToArray(), [2, 0, 0, 0, 0, 1])))
        {
            freshControl.ActivateLease(proposal, SessionLeaseProtocolLab.MinimumTtl);
            freshControl.RenewLease(proposal, SessionLeaseProtocolLab.MaximumTtl);
            freshControl.RevokeLease(proposal);
        }
        Check(leaseIo.Activations == 1 && leaseIo.Renewals == 1 && leaseIo.Revocations == 1,
            "lease IOCTL sequence");
        foreach (var mode in new[] { 11, 12, 13 })
        {
            leaseIo.Mode = mode;
            using var rejected = SessionLeaseProtocolLab.PrepareAfterAdmission(leaseProfile,
                new DriverIdentityLab(42, 0x1234, Enumerable.Range(1, 16).Select(i => (byte)i).ToArray(), [2, 0, 0, 0, 0, 1]));
            if (mode == 13) Reject<IOException>(() => freshControl.ActivateLease(rejected, SessionLeaseProtocolLab.MinimumTtl));
            else Reject<InvalidDataException>(() => freshControl.ActivateLease(rejected, SessionLeaseProtocolLab.MinimumTtl));
            Reject<InvalidOperationException>(() => rejected.BeginRenew(SessionLeaseProtocolLab.MinimumTtl));
        }
        Check(((DriverControlLab.ActivateCode >> 14) & 3) == 2 &&
            ((DriverControlLab.RenewCode >> 14) & 3) == 2 &&
            ((DriverControlLab.RevokeCode >> 14) & 3) == 2, "lease IOCTLs need write access");
        control.Dispose();
        Check(io.Disposed, "handle not closed");
        Reject<ObjectDisposedException>(control.VerifyCapabilities);
        Reject<ObjectDisposedException>(() => control.OpenDataEndpoint(identity, frameBinding));
        Console.WriteLine("OK: LAB_ONLY KVI1/KVI2, BIND and KVA1/KVR1/KVX1 IOCTL vectors and refusals (mock IOCTL)");
    }
}
