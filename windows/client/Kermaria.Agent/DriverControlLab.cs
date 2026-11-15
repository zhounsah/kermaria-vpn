using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Agent;

// LAB_ONLY: this control handle reserves an adapter locally. It never proves
// organization, server admission or a working tunnel. TX/RX remain unavailable.
internal readonly record struct DriverInstanceLab(ulong Luid, ulong Generation);
internal sealed class DriverIdentityLab
{
    private readonly byte[] instanceId, mac;
    internal ulong Luid { get; }
    internal ulong Generation { get; }
    internal ReadOnlyMemory<byte> InstanceId => instanceId;
    internal ReadOnlyMemory<byte> Mac => mac;
    internal DriverIdentityLab(ulong luid, ulong generation, byte[] instanceId, byte[] mac)
    {
        Luid = luid; Generation = generation;
        this.instanceId = (byte[])instanceId.Clone();
        this.mac = (byte[])mac.Clone();
    }
}

internal interface IDriverControlIoLab : IDisposable
{
    uint Call(uint code, byte[] input, byte[]? output);
}

internal interface IDriverControlBufferIoLab : IDriverControlIoLab
{
    uint CallBuffered(uint code, byte[] input, int inputLength, byte[]? output, int outputCapacity);
}

// Provisioned package identity, independent of transport scope or adapter discovery.
internal static class DriverControlIdentityLab
{
    internal const string Lab = "LAB_ONLY", Production = "PRODUCTION";
    internal static string DevicePath(string? identity) => identity switch
    {
        Lab => @"\\.\KermariaVpnLabControl",
        Production => @"\\.\KermariaVpnControl",
        _ => throw new InvalidDataException("Identité de paquet pilote absente ou inconnue")
    };
}

internal sealed class DriverControlLab : IDisposable
{
    private const uint DeviceType = 0x22, MethodBuffered = 0;
    private const uint FileReadData = 1, FileWriteData = 2;
    internal const uint CapsCode = (DeviceType << 16) | (FileReadData << 14) | (0x802u << 2) | MethodBuffered;
    internal const uint QueryCode = (DeviceType << 16) | (FileReadData << 14) | (0x803u << 2) | MethodBuffered;
    internal const uint BindCode = (DeviceType << 16) | (FileWriteData << 14) | (0x804u << 2) | MethodBuffered;
    internal const uint IdentityCode = (DeviceType << 16) | (FileReadData << 14) | (0x805u << 2) | MethodBuffered;
    internal const uint ActivateCode = (DeviceType << 16) | (FileWriteData << 14) | (0x806u << 2) | MethodBuffered;
    internal const uint RenewCode = (DeviceType << 16) | (FileWriteData << 14) | (0x807u << 2) | MethodBuffered;
    internal const uint RevokeCode = (DeviceType << 16) | (FileWriteData << 14) | (0x808u << 2) | MethodBuffered;
    internal const uint RecoverBindCode = (DeviceType << 16) | (FileWriteData << 14) | (0x80Bu << 2) | MethodBuffered;
    internal const uint PumpReserveCode = (DeviceType << 16) | (FileWriteData << 14) | (0x80Cu << 2) | MethodBuffered;
    internal const uint PumpCancelCode = (DeviceType << 16) | (FileWriteData << 14) | (0x80Du << 2) | MethodBuffered;
    internal const uint PumpPresenceCode = (DeviceType << 16) | (FileWriteData << 14) | (0x80Eu << 2) | MethodBuffered;
    private readonly IDriverControlIoLab io;
    private bool disposed;
    private bool readinessCapable;
    private DriverDataV2Options? dataOptions;
    private DriverIdentityLab? dataIdentity;
    private byte[]? dataOrganization;

    internal DriverControlLab(IDriverControlIoLab io) => this.io = io ?? throw new ArgumentNullException(nameof(io));
    // Service sessions pass the identity carried by their provisioned settings.
    internal static DriverControlLab Open(string driverIdentity, Func<string, IDriverControlIoLab>? openIo = null) =>
        new(WindowsDriverControlIoLab.Open(driverIdentity, openIo));

    internal void VerifyCapabilities()
    {
        ThrowIfDisposed();
        readinessCapable = false; // A failed or repeated negotiation must fail closed.
        var output = new byte[16];
        var written = io.Call(CapsCode, "KVQ1\u0001\0\0\0"u8.ToArray(), output);
        ReadOnlySpan<byte> expected = "KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8;
        var capability = output[8]; output[8] = 0;
        if (written != output.Length || capability is not (0 or 1) ||
            !output.AsSpan().SequenceEqual(expected))
            throw new InvalidDataException("Réponse de capacités pilote invalide");
        readinessCapable = capability == 1;
    }

    internal void RequireReadinessCapability()
    {
        ThrowIfDisposed();
        if (!readinessCapable) throw new NotSupportedException("Capacité KVL0 non annoncée");
    }

    internal DriverInstanceLab QueryInstance(ulong luid)
    {
        ThrowIfDisposed();
        if (luid == 0) throw new ArgumentOutOfRangeException(nameof(luid));
        var input = new byte[16];
        "KVI1"u8.CopyTo(input);
        input[4] = 1;
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(8), luid);
        var output = new byte[24];
        var written = io.Call(QueryCode, input, output);
        if (written != output.Length || !output.AsSpan(0, 4).SequenceEqual("KVO1"u8) ||
            output[4] != 1 || output[5] != 0 || output[6] != 0 || output[7] != 0 ||
            BinaryPrimitives.ReadUInt64LittleEndian(output.AsSpan(8)) != luid)
            throw new InvalidDataException("Réponse d'instance pilote invalide");
        var generation = BinaryPrimitives.ReadUInt64LittleEndian(output.AsSpan(16));
        if (generation == 0) throw new InvalidDataException("Génération pilote nulle");
        return new DriverInstanceLab(luid, generation);
    }

    internal DriverInstanceLab BindInstance(ulong luid)
    {
        ThrowIfDisposed();
        var instance = QueryInstance(luid);
        var input = new byte[24];
        "KVB1"u8.CopyTo(input);
        input[4] = 1;
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(8), instance.Luid);
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(16), instance.Generation);
        _ = io.Call(BindCode, input, null);
        return instance;
    }

    internal DriverIdentityLab QueryIdentity(ulong luid)
    {
        ThrowIfDisposed();
        if (luid == 0) throw new ArgumentOutOfRangeException(nameof(luid));
        var input = new byte[16];
        "KVI2"u8.CopyTo(input); input[4] = 2;
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(8), luid);
        var output = new byte[48];
        var written = io.Call(IdentityCode, input, output);
        if (written != output.Length || !output.AsSpan(0, 4).SequenceEqual("KVO2"u8) ||
            output[4] != 2 || output[5] != 0 || output[6] != 0 || output[7] != 0 ||
            BinaryPrimitives.ReadUInt64LittleEndian(output.AsSpan(8)) != luid ||
            output[46] != 0 || output[47] != 0)
            throw new InvalidDataException("Réponse d'identité pilote invalide");
        var generation = BinaryPrimitives.ReadUInt64LittleEndian(output.AsSpan(16));
        var instanceId = output.AsSpan(24, 16).ToArray();
        var mac = output.AsSpan(40, 6).ToArray();
        if (generation == 0 || instanceId.All(b => b == 0) || (mac[0] & 1) != 0 || mac.All(b => b == 0))
            throw new InvalidDataException("Identité ou MAC pilote invalide");
        return new DriverIdentityLab(luid, generation, instanceId, mac);
    }

    internal DriverIdentityLab BindIdentity(ulong luid)
    {
        ThrowIfDisposed();
        var identity = QueryIdentity(luid);
        var input = new byte[24];
        "KVB1"u8.CopyTo(input); input[4] = 1;
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(8), identity.Luid);
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(16), identity.Generation);
        _ = io.Call(BindCode, input, null);
        return identity;
    }

    // KVB2 claims the exact instance and returns the kernel's identity on
    // this same FILE_OBJECT. It is a recovery fence, not pump readiness.
    internal DriverIdentityLab RecoverBindIdentity(DriverIdentityLab expected)
    {
        ThrowIfDisposed(); ArgumentNullException.ThrowIfNull(expected);
        if (expected.Luid == 0 || expected.Generation == 0)
            throw new InvalidDataException("Identité de récupération invalide");
        var input = new byte[24];
        "KVB2"u8.CopyTo(input); input[4] = 2;
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(8), expected.Luid);
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(16), expected.Generation);
        var output = new byte[48];
        var written = io.Call(RecoverBindCode, input, output);
        if (written != output.Length || !output.AsSpan(0, 8).SequenceEqual("KBR0\u0001\0\0\0"u8) ||
            BinaryPrimitives.ReadUInt64LittleEndian(output.AsSpan(8)) != expected.Luid ||
            BinaryPrimitives.ReadUInt64LittleEndian(output.AsSpan(16)) != expected.Generation ||
            !output.AsSpan(24, 16).SequenceEqual(expected.InstanceId.Span) ||
            !output.AsSpan(40, 6).SequenceEqual(expected.Mac.Span) || output[46] != 0 || output[47] != 0)
            throw new InvalidDataException("Accusé noyau de récupération incohérent");
        return expected;
    }

    internal void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl)
    {
        ThrowIfDisposed(); ArgumentNullException.ThrowIfNull(proposal);
        var request = proposal.BeginActivate(ttl);
        var response = new byte[16];
        try
        {
            if (io.Call(ActivateCode, request, response) != response.Length)
                throw new InvalidDataException("Réponse d'activation pilote incomplète");
            proposal.AcceptResponse(response);
        }
        catch { _ = proposal.Revoke(); throw; }
    }

    internal void RenewLease(SessionLeaseProtocolLab proposal, ulong ttl)
    {
        ThrowIfDisposed(); ArgumentNullException.ThrowIfNull(proposal);
        var request = proposal.BeginRenew(ttl);
        var response = new byte[16];
        try
        {
            if (io.Call(RenewCode, request, response) != response.Length)
                throw new InvalidDataException("Réponse de renouvellement pilote incomplète");
            proposal.AcceptResponse(response);
        }
        catch { _ = proposal.Revoke(); throw; }
    }

    internal void RevokeLease(SessionLeaseProtocolLab proposal)
    {
        ThrowIfDisposed(); ArgumentNullException.ThrowIfNull(proposal);
        _ = io.Call(RevokeCode, proposal.Revoke(), null);
    }

    internal CandidateEpochLab QueryReadinessCandidate(SessionLeaseProtocolLab lease, DriverIdentityLab identity)
    {
        ThrowIfDisposed(); ArgumentNullException.ThrowIfNull(lease);
        var snapshot = lease.ReadinessSnapshot(identity);
        try
        {
            var reply = new byte[32];
            var request = ReadinessContractLab.EncodeEpochQuery(snapshot.Nonce);
            uint count;
            try { count = io.Call(ReadinessContractLab.QueryIoctl, request, reply); }
            finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(request); }
            lease.VerifyReadinessSnapshot(identity, snapshot.Nonce, snapshot.Deadline);
            return ReadinessContractLab.ParseEpochResponse(reply, count, identity.Generation, snapshot.Deadline);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(snapshot.Nonce); }
    }

    internal void RegisterPump(SessionLeaseProtocolLab lease, DriverIdentityLab identity,
        CandidateEpochLab candidate, bool tx) => SendPumpObservation(lease, identity, candidate, tx, false);

    internal void ReportPumpPresence(SessionLeaseProtocolLab lease, DriverIdentityLab identity,
        CandidateEpochLab candidate, bool tx) => SendPumpObservation(lease, identity, candidate, tx, true);

    private void SendPumpObservation(SessionLeaseProtocolLab lease, DriverIdentityLab identity,
        CandidateEpochLab candidate, bool tx, bool presence)
    {
        ThrowIfDisposed(); ArgumentNullException.ThrowIfNull(lease);
        var snapshot = lease.ReadinessSnapshot(identity, presence);
        try
        {
            if (candidate.Epoch == 0 || candidate.Generation != identity.Generation ||
                (!presence && candidate.Deadline != snapshot.Deadline))
                throw new InvalidDataException("Réservation de pompe périmée");
            var request = new byte[56];
            try
            {
                (presence ? "KPH1"u8 : "KPR1"u8).CopyTo(request);
                request[4] = 1; request[8] = tx ? (byte)1 : (byte)2;
                BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(16), identity.Luid);
                BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(24), identity.Generation);
                BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(32), candidate.Epoch);
                snapshot.Nonce.CopyTo(request, 40);
                _ = io.Call(presence ? PumpPresenceCode : PumpReserveCode, request, null);
                lease.VerifyReadinessSnapshot(identity, snapshot.Nonce, snapshot.Deadline, presence);
            }
            finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(request); }
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(snapshot.Nonce); }
    }

    internal void CancelPumps(ReadOnlySpan<byte> leaseNonce)
    {
        ThrowIfDisposed();
        if (leaseNonce.Length != 16 || leaseNonce.IndexOfAnyExcept((byte)0) < 0)
            throw new ArgumentException("Nonce de réservation invalide", nameof(leaseNonce));
        var request = new byte[24];
        try
        {
            "KPC1"u8.CopyTo(request); request[4] = 1;
            leaseNonce.CopyTo(request.AsSpan(8));
            _ = io.Call(PumpCancelCode, request, null);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(request); }
    }

    internal ReadinessAckLab SubmitReadiness(SessionLeaseProtocolLab lease, DriverIdentityLab identity,
        FrameBridgeBinding binding, CandidateEpochLab candidate)
    {
        ThrowIfDisposed(); ArgumentNullException.ThrowIfNull(lease);
        RequireReadinessCapability();
        if (!binding.Valid || binding.Instance != Convert.ToHexString(identity.InstanceId.Span) ||
            binding.Generation != identity.Generation || candidate.Generation != identity.Generation ||
            binding.Session.Length != 32 || !binding.Session.All(Uri.IsHexDigit))
            throw new InvalidDataException("Liaison KVL1 incohérente");
        var snapshot = lease.ReadinessSnapshot(identity);
        try
        {
            if (snapshot.Deadline != candidate.Deadline) throw new InvalidDataException("Échéance KVE0 périmée");
            var request = ReadinessContractLab.Encode(identity.Luid, identity.Generation, candidate.Epoch,
                snapshot.Nonce, Convert.FromHexString(binding.Session));
            lease.VerifyReadinessSnapshot(identity, snapshot.Nonce, snapshot.Deadline);
            var reply = new byte[ReadinessAckLab.Size];
            try
            {
                var written = io.Call(ReadinessContractLab.Ioctl, request, reply);
                lease.VerifyReadinessSnapshot(identity, snapshot.Nonce, snapshot.Deadline);
                return ReadinessAckLab.Parse(reply, written,
                    new(identity.Luid, identity.Generation, candidate.Epoch, snapshot.Nonce,
                        Convert.FromHexString(binding.Session)), snapshot.Deadline);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(request);
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(reply);
            }
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(snapshot.Nonce); }
    }

    internal bool OwnsDataEndpoint(DriverFrameEndpointLab endpoint) => !disposed && endpoint.UsesControl(io);
    internal DriverIoMetricsSnapshot? CaptureIoMetrics() => (io as IDriverIoMetricsLab)?.CaptureIoMetrics();
    internal ulong[]? CaptureKernelCounters()
    {
        ThrowIfDisposed();
        if (dataOptions?.StatsSupported != true || dataIdentity is null || dataOrganization is null) return null;
        var response = new byte[272];
        var request = DriverDataV2Lab.Request(4, dataIdentity.InstanceId.ToArray(), dataOrganization, dataIdentity.Generation);
        return DriverDataV2Lab.ParseStats(response, io.Call(DriverDataV2Lab.StatsCode, request, response), dataIdentity.Generation);
    }

    internal DriverFrameEndpointLab OpenDataEndpoint(DriverIdentityLab identity, FrameBridgeBinding binding)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(binding);
        if (!binding.Valid || binding.Instance != Convert.ToHexString(identity.InstanceId.Span) ||
            binding.Generation != identity.Generation)
            throw new InvalidDataException("Liaison de données pilote incohérente");
        dataOptions = DriverDataV2Options.Negotiate(io);
        dataIdentity = identity;
        dataOrganization = OrganizationTagLab.ForId(binding.Organization);
        return new DriverFrameEndpointLab(io, identity, binding.Organization, binding.Hub, binding.Session, dataOptions);
    }

    internal void VerifyUnadmittedDataDeniedLab()
    {
        ThrowIfDisposed();
        foreach (var code in new[] { DriverFrameEndpointLab.TxPullCode, DriverFrameEndpointLab.RxPushCode })
        {
            try
            {
                _ = io.Call(code, new byte[56], code == DriverFrameEndpointLab.TxPullCode ? new byte[64] : null);
                throw new InvalidDataException("Data IOCTL unexpectedly accepted before server admission");
            }
            catch (IOException ex) when (ex.InnerException is Win32Exception w && w.NativeErrorCode == 5) { }
        }
    }

    private void ThrowIfDisposed() { if (disposed) throw new ObjectDisposedException(nameof(DriverControlLab)); }
    public void Dispose() { if (!disposed) { disposed = true; io.Dispose(); } }
}

internal sealed class WindowsDriverControlIoLab : IDriverControlBufferIoLab, IDriverIoMetricsLab, IDriverDataV2IoLab
{
    private const uint GenericRead = 0x80000000, GenericWrite = 0x40000000;
    private const uint ShareRead = 1, ShareWrite = 2, OpenExisting = 3;
    private readonly SafeFileHandle handle;
    private static long nextHandleId;
    private readonly long handleId = Interlocked.Increment(ref nextHandleId);
    private long callSequence, renewalVersion;
    private readonly DriverIoMetricsLab metrics = new();
    public DriverIoMetricsSnapshot CaptureIoMetrics() => metrics.Snapshot();
    private WindowsDriverControlIoLab(SafeFileHandle handle) => this.handle = handle;

    internal static IDriverControlIoLab Open(string driverIdentity, Func<string, IDriverControlIoLab>? openIo = null)
    {
        var devicePath = DriverControlIdentityLab.DevicePath(driverIdentity);
        // Tests use the very same mapping without opening a native handle. A
        // failed open is returned to the caller; no alternate device is tried.
        if (openIo is not null) return openIo(devicePath);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var handle = CreateFileW(devicePath, GenericRead | GenericWrite,
            ShareRead | ShareWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            throw new IOException("Contrôle Kermaria VPN indisponible", new Win32Exception(error));
        }
        return new WindowsDriverControlIoLab(handle);
    }

    public uint Call(uint code, byte[] input, byte[]? output) =>
        CallBuffered(code, input, input?.Length ?? throw new ArgumentNullException(nameof(input)), output, output?.Length ?? 0);

    public uint CallBuffered(uint code, byte[] input, int inputLength, byte[]? output, int outputCapacity)
    {
        ArgumentNullException.ThrowIfNull(input);
        if ((uint)inputLength > (uint)input.Length) throw new ArgumentOutOfRangeException(nameof(inputLength));
        if (outputCapacity < 0 || outputCapacity > (output?.Length ?? 0)) throw new ArgumentOutOfRangeException(nameof(outputCapacity));
        if (handle.IsClosed || handle.IsInvalid) throw new ObjectDisposedException(nameof(WindowsDriverControlIoLab));
        var sequence = Interlocked.Increment(ref callSequence);
        var renewalBefore = Interlocked.Read(ref renewalVersion);
        var started = Stopwatch.GetTimestamp();
        if (!DeviceIoControl(handle, code, input, (uint)inputLength, output,
            (uint)outputCapacity, out var written, IntPtr.Zero))
        {
            // Capture Win32 before any other call. No request bytes, nonce,
            // kernel pointer, raw handle or absolute lease deadline are logged.
            var error = Marshal.GetLastPInvokeError();
            metrics.Record(code, input, output, 0, false, error, Stopwatch.GetTimestamp() - started, inputLength);
            throw new IOException($"IOCTL Kermaria VPN refusé op={OperationName(code)} code=0x{code:X8} " +
                $"handle_id={handleId} call={sequence} handle_open={!handle.IsClosed && !handle.IsInvalid} " +
                $"renewal_before={renewalBefore} renewal_after={Interlocked.Read(ref renewalVersion)} " +
                $"elapsed_us={Stopwatch.GetElapsedTime(started).TotalMicroseconds:F0} native_code={error}",
                new Win32Exception(error));
        }
        metrics.Record(code, input, output, written, true, 0, Stopwatch.GetTimestamp() - started, inputLength);
        if (code == DriverControlLab.RenewCode) Interlocked.Increment(ref renewalVersion);
        return written;
    }

    internal static string OperationName(uint code) => code switch
    {
        DriverFrameEndpointLab.TxPullCode => "TX_PULL",
        DriverFrameEndpointLab.RxPushCode => "RX_PUSH",
        DriverControlLab.ActivateCode => "KVA1",
        DriverControlLab.RenewCode => "KVR1",
        DriverControlLab.RevokeCode => "KVX1",
        DriverControlLab.PumpReserveCode => "KPR1",
        DriverControlLab.PumpPresenceCode => "KPH1",
        DriverControlLab.PumpCancelCode => "KPC1",
        ReadinessContractLab.Ioctl => "KVL1",
        ReadinessContractLab.QueryIoctl => "KVE1",
        DriverControlLab.RecoverBindCode => "KVB2",
        DriverControlLab.CapsCode => "KVQ1",
        DriverControlLab.QueryCode => "KVI1",
        DriverControlLab.IdentityCode => "KVI2",
        DriverControlLab.BindCode => "KVB1",
        DriverDataV2Lab.CapsCode => "DATA_CAPS",
        DriverDataV2Lab.TxCode => "TX_BATCH",
        DriverDataV2Lab.RxCode => "RX_BATCH",
        DriverDataV2Lab.NotifyCode => "NOTIFY",
        DriverDataV2Lab.StatsCode => "STATS",
        _ => "unknown"
    };
    public void Dispose() => handle.Dispose();

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint code,
        [In] byte[] input, uint inputLength, [Out] byte[]? output, uint outputLength,
        out uint bytesReturned, IntPtr overlapped);
}
