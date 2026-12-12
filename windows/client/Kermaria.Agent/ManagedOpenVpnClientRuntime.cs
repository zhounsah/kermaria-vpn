using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kermaria.NativeVpn;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal sealed record ManagedOpenVpnClientPlan(string WorkerExecutable, string WorkerSha256, CommunityWorkerPackage Package,
    TapWindows6Binding Tap, string MachineCertificateThumbprint, CommunityWorkerPublicFile ServerCa,
    CommunityWorkerPublicFile ServerCrl, string WorkRoot);

internal sealed record CommunityClientOpen(CommunityWorkerPackage Package, string ProfileFile, string Endpoint,
    string AssignedIp, string TapGuid, string LocalCertificateThumbprint, string ServerCertificateSha256,
    CommunityWorkerPublicFile ServerCa, CommunityWorkerPublicFile ServerCrl, string StageCredentialsFile,
    string StageSecretSha256, string LeaseId, uint LifetimeMs);

/// <summary>Owned managed-client transport, behind an explicit trusted plan.
/// The commercial catalog remains closed pending native qualification.</summary>
internal sealed class ManagedOpenVpnClientRuntime : INativeSession
{
    private sealed record WorkerState(string State);
    private sealed record WorkerObservation(string State, uint ProcessId, ulong ProcessCreationFiletime);
    private readonly Process worker;
    private readonly FileStream image;
    private readonly FileStream driver;
    private readonly Task stderr;
    private readonly INativeAuthorization authorization;
    private readonly ManagedOpenVpnClientPlan plan;
    private readonly string assigned;
    private readonly Guid leaseId;
    private readonly string directory;
    private readonly (string Path, string Hash)[] files;
    private WorkerObservation? peer;
    private ManagedNativeInterface? ownedInterface;
    private bool held;
    private bool disposed;

    private ManagedOpenVpnClientRuntime(Process worker, FileStream image, FileStream driver, string directory,
        (string Path, string Hash)[] files, ManagedOpenVpnClientPlan plan, string assigned, Guid leaseId, INativeAuthorization authorization)
    {
        this.worker = worker;
        this.image = image;
        this.driver = driver;
        this.directory = directory;
        this.files = files;
        this.plan = plan;
        this.assigned = assigned;
        this.leaseId = leaseId;
        this.authorization = authorization;
        stderr = worker.StandardError.BaseStream.CopyToAsync(Stream.Null);
    }

    internal ManagedNativeInterface CaptureInterface() => ownedInterface ??
        throw new AuthenticationException("Interface Community sans observation native.");

    private Stream Input => worker.StandardInput.BaseStream;
    private Stream Output => worker.StandardOutput.BaseStream;

    internal static async Task<ManagedOpenVpnClientRuntime> StartAsync(ManagedNativeStage stage, byte[] stageSecret,
        ManagedOpenVpnClientPlan plan, INativeAuthorization authorization, CancellationToken token)
    {
        authorization.Check();
        ManagedNativeContract.ValidateOpenVpnStageCandidate(stage, DateTimeOffset.UtcNow);
        if (!ManagedNativeContract.Hash(plan.WorkerSha256) || stageSecret.Length != 43 ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(stageSecret), Convert.FromHexString(stage.SecretSha256)))
            throw Refused();
        VerifyMachineCertificate(plan.MachineCertificateThumbprint, stage.ClientCertificateSha256);
        VerifyNoTapAddress(plan.Tap);
        PilotProfilesLab.CheckDirectory(new DirectoryInfo(plan.WorkRoot));
        L3ServiceLab.RequireDacl(new DirectoryInfo(plan.WorkRoot).GetAccessControl());
        var directory = Path.Combine(plan.WorkRoot, stage.LeaseId.ToString("N"));
        if (Path.Exists(directory)) throw Refused();
        var profile = Path.Combine(directory, "client.ovpn");
        var credentials = Path.Combine(directory, "stage-auth");
        byte[] contents = Encoding.UTF8.GetBytes(ManagedOpenVpnClientProfile.Render(stage, DateTimeOffset.UtcNow,
            plan.Tap.InterfaceId, plan.MachineCertificateThumbprint, plan.ServerCa.Path, plan.ServerCrl.Path, credentials));
        byte[] user = Encoding.ASCII.GetBytes(stage.LeaseId.ToString("D"));
        byte[] credentialBytes = new byte[user.Length + stageSecret.Length + 2];
        user.CopyTo(credentialBytes, 0);
        credentialBytes[user.Length] = (byte)'\n';
        stageSecret.CopyTo(credentialBytes, user.Length + 1);
        credentialBytes[^1] = (byte)'\n';
        var created = new List<(string Path, string Hash)>();
        FileStream? binary = null, driver = null;
        Process? process = null;
        ManagedOpenVpnClientRuntime? result = null;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        var remaining = stage.ExpiresAt - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero) throw Refused();
        limit.CancelAfter(remaining);
        try
        {
            binary = OpenVerifiedBinary(plan);
            driver = TapWindows6NativeDevice.PinApprovedDriver();
            WindowsCommercialProfileImportStore.EnsurePrivate(directory);
            WritePrivate(profile, contents, created);
            WritePrivate(credentials, credentialBytes, created);
            var open = new CommunityClientOpen(plan.Package, profile, $"{stage.EndpointIp}:{stage.EndpointPort}",
                stage.AssignedClientIp!, plan.Tap.InterfaceId.ToString("D"), plan.MachineCertificateThumbprint,
                stage.OpenVpnServerCertificateSha256!, plan.ServerCa, plan.ServerCrl, credentials, stage.SecretSha256,
                stage.LeaseId.ToString("D"), checked((uint)remaining.TotalMilliseconds));
            var start = new ProcessStartInfo(plan.WorkerExecutable)
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            start.Environment.Clear();
            start.Environment["SystemRoot"] = Path.GetDirectoryName(Environment.SystemDirectory)!;
            start.Environment["PATH"] = Environment.SystemDirectory;
            authorization.Check();
            limit.Token.ThrowIfCancellationRequested();
            process = Process.Start(start) ?? throw Refused();
            result = new(process, binary, driver, directory, created.ToArray(), plan, stage.AssignedClientIp!, stage.LeaseId, authorization);
            await CommunityWorkerFrames.WriteAsync(result.Input, open, limit.Token).ConfigureAwait(false);
            if ((await CommunityWorkerFrames.ReadAsync<WorkerState>(result.Output, limit.Token).ConfigureAwait(false)).State != "held")
                throw Refused();
            result.held = true;
            await CommunityWorkerFrames.WriteAsync(result.Input, new { operation = "release" }, limit.Token).ConfigureAwait(false);
            if ((await CommunityWorkerFrames.ReadAsync<WorkerState>(result.Output, limit.Token).ConfigureAwait(false)).State != "released")
                throw Refused();
            while (!(await result.ObserveAsync(limit.Token).ConfigureAwait(false)).Negotiated)
                await Task.Delay(150, limit.Token).ConfigureAwait(false);
            return result;
        }
        catch
        {
            if (result is not null) await result.DisposeAsync().ConfigureAwait(false);
            else
            {
                if (process is not null) { await CloseWorkerAsync(process).ConfigureAwait(false); process.Dispose(); }
                driver?.Dispose();
                binary?.Dispose();
                RemoveFiles(directory, created);
            }
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(credentialBytes); }
    }

    internal async Task SetLeaseDeadlineAsync(ManagedNativeLease lease, CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        authorization.Check();
        var remaining = lease.ExpiresAt - DateTimeOffset.UtcNow;
        if (lease.LeaseId != leaseId || lease.Protocol != "openvpn" || lease.ClientIp != assigned ||
            remaining <= TimeSpan.Zero || remaining > TimeSpan.FromSeconds(60))
            throw Refused();
        await CommunityWorkerFrames.WriteAsync(Input, new
        {
            operation = "renew", leaseId = leaseId.ToString("D"),
            lifetimeMs = checked((uint)remaining.TotalMilliseconds)
        }, token).ConfigureAwait(false);
        if ((await CommunityWorkerFrames.ReadAsync<WorkerState>(Output, token).ConfigureAwait(false)).State != "renewed")
            throw Refused();
        authorization.Check();
        _ = CaptureInterface().Check();
    }

    public async Task<NativeObservation> ObserveAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        authorization.Check();
        await CommunityWorkerFrames.WriteAsync(Input, new { operation = "observe" }, cancellationToken).ConfigureAwait(false);
        var observed = await CommunityWorkerFrames.ReadAsync<WorkerObservation>(Output, cancellationToken).ConfigureAwait(false);
        authorization.Check();
        if (observed.ProcessId == 0 || observed.ProcessCreationFiletime == 0 ||
            peer is { } known && (observed.ProcessId != known.ProcessId || observed.ProcessCreationFiletime != known.ProcessCreationFiletime))
            throw Refused();
        if (observed.State == "waiting" && peer is null)
            return new("openvpn", false, 0, null, 0, 0, null, "waiting");
        if (observed.State != "observed") throw Refused();
        peer = observed;
        if (ownedInterface is null)
        {
            if (NativeTapStillPending(plan.Tap, assigned))
                return new("openvpn", false, 0, null, 0, 0, null, "waiting_adapter");
            ownedInterface = ManagedNativeInterface.CaptureOpenVpn(plan.Tap, IPAddress.Parse(assigned));
        }
        var counters = ownedInterface.Check().GetIPv4Statistics();
        return new("openvpn", true, ownedInterface.Index, assigned, checked((ulong)counters.BytesSent),
            checked((ulong)counters.BytesReceived), null, "observed");
    }

    private static bool NativeTapStillPending(TapWindows6Binding binding, string assigned)
    {
        TapWindows6NativeDevice.VerifyInstalledBinding(binding);
        var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(item =>
            Guid.TryParse(item.Id, out var guid) && guid == binding.InterfaceId);
        var addresses = adapter.GetIPProperties().UnicastAddresses
            .Where(item => item.Address.AddressFamily == AddressFamily.InterNetwork).ToArray();
        if (addresses.Length == 0) return true;
        if (addresses.Length != 1 || addresses[0].Address.ToString() != assigned)
            throw Refused();
        return addresses[0].DuplicateAddressDetectionState == DuplicateAddressDetectionState.Tentative ||
            addresses[0].DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred &&
            adapter.OperationalStatus != OperationalStatus.Up;
    }

    private static void VerifyNoTapAddress(TapWindows6Binding binding)
    {
        TapWindows6NativeDevice.VerifyInstalledBinding(binding);
        var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(item =>
            Guid.TryParse(item.Id, out var guid) && guid == binding.InterfaceId);
        if (adapter.GetIPProperties().UnicastAddresses.Any(item => item.Address.AddressFamily == AddressFamily.InterNetwork))
            throw Refused();
    }

    private static void VerifyMachineCertificate(string thumbprint, string expectedSha256)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var candidates = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, true);
        try
        {
            if (candidates.Count != 1 || !candidates[0].HasPrivateKey || !string.Equals(
                candidates[0].GetCertHashString(HashAlgorithmName.SHA256), expectedSha256, StringComparison.OrdinalIgnoreCase))
                throw Refused();
        }
        finally { foreach (var cert in candidates) cert.Dispose(); }
    }

    internal static FileStream OpenVerifiedBinary(ManagedOpenVpnClientPlan plan)
    {
        var file = new FileInfo(plan.WorkerExecutable);
        PilotProfilesLab.CheckDirectory(file.Directory!);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw Refused();
        var pin = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            PilotProfilesLab.CheckAcl(pin.GetAccessControl());
            L3ServiceLab.RequireDacl(pin.GetAccessControl());
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(pin), Convert.FromHexString(plan.WorkerSha256)))
                throw Refused();
            return pin;
        }
        catch { pin.Dispose(); throw; }
    }

    private static void WritePrivate(string path, byte[] payload, List<(string Path, string Hash)> created)
    {
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        created.Add((path, Convert.ToHexString(SHA256.HashData(payload))));
        stream.Write(payload);
        stream.Flush(true);
    }

    private static void RemoveFiles(string directory, IReadOnlyList<(string Path, string Hash)> files)
    {
        if (!Directory.Exists(directory)) return;
        PilotProfilesLab.CheckDirectory(new DirectoryInfo(directory));
        if (Directory.EnumerateFileSystemEntries(directory).Count() != files.Count) throw Refused();
        foreach (var file in files)
        {
            if (!File.Exists(file.Path) || (File.GetAttributes(file.Path) & FileAttributes.ReparsePoint) != 0)
                throw Refused();
            using var input = new FileStream(file.Path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length > 16384 ||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), Convert.FromHexString(file.Hash)))
                throw Refused();
        }
        foreach (var file in files) File.Delete(file.Path);
        Directory.Delete(directory);
    }

    private static async Task CloseWorkerAsync(Process worker)
    {
        if (worker.HasExited) return;
        worker.StandardInput.Close();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        try { await worker.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!worker.HasExited)
        {
            worker.Kill(entireProcessTree: true);
            await worker.WaitForExitAsync().ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (disposed) return;
        disposed = true;
        var errors = new List<Exception>();
        if (held)
        {
            try
            {
                if (worker.HasExited) throw Refused();
                using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                await CommunityWorkerFrames.WriteAsync(Input, new { operation = "stop" }, stop.Token).ConfigureAwait(false);
                var reply = await CommunityWorkerFrames.ReadAsync<WorkerState>(Output, stop.Token).ConfigureAwait(false);
                if (reply.State != "stopped") throw Refused();
                await worker.WaitForExitAsync(stop.Token).ConfigureAwait(false);
                if (worker.ExitCode != 0) throw Refused();
            }
            catch (Exception error) { errors.Add(error); }
        }
        try
        {
            await CloseWorkerAsync(worker).ConfigureAwait(false);
            await stderr.ConfigureAwait(false);
            // TAP enumeration can briefly lag behind the verified process exit.
            for (int attempt = 0;; attempt++)
            {
                try { VerifyNoTapAddress(plan.Tap); break; }
                catch (AuthenticationException) when (attempt < 19)
                { await Task.Delay(100).ConfigureAwait(false); }
            }
        }
        catch (Exception error) { errors.Add(error); }
        finally
        {
            worker.Dispose();
            image.Dispose();
            driver.Dispose();
            try { RemoveFiles(directory, files); }
            catch (Exception error) { errors.Add(error); }
        }
        if (errors.Count != 0) throw new AggregateException("Restitution Community client non confirmée.", errors);
    }

    private static AuthenticationException Refused() => new("Liaison native Community client refusée.");
}
