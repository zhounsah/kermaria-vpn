using System.Buffers.Binary;
using System.IO;
using System.Net;
using Kermaria.Agent;

internal static class SessionQuarantineLabTests
{
    // Boundary fake models an IOCTL that took effect but whose reply was lost;
    // closing its handle intentionally does not claim kernel rundown succeeded.
    private sealed class Device : IDriverControlIoLab
    {
        internal bool ActivationReplyLost, RevokeReplyLost, KernelActive, Disposed;
        internal int Binds, Activations, Revokes;
        internal ulong Generation = 5;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            if (code == DriverControlLab.CapsCode)
            { "KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8.CopyTo(output!); return 16; }
            if (code == DriverControlLab.IdentityCode)
            {
                "KVO2\u0002\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 42);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), Generation);
                Enumerable.Range(1,16).Select(i => (byte)i).ToArray().CopyTo(output!,24);
                new byte[] { 2,0,0,0,0,1 }.CopyTo(output!,40); return 48;
            }
            if (code == DriverControlLab.BindCode) { ++Binds; return 0; }
            if (code == DriverControlLab.ActivateCode)
            {
                ++Activations; KernelActive = true;
                if (ActivationReplyLost) throw new IOException("KVA1 response lost");
                "KVR0\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 500); return 16;
            }
            if (code == DriverControlLab.RevokeCode)
            {
                ++Revokes;
                if (RevokeReplyLost) throw new IOException("KVX1 not acknowledged");
                KernelActive = false; return 0;
            }
            throw new Exception("unexpected IOCTL");
        }
        public void Dispose() => Disposed = true;
    }
    private sealed class Gate : IKernelReadinessGateLab
    { public void RequireCapability() { } public void RequireAvailable(FrameBridgeBinding binding) { } }
    private sealed class Transport : IAsyncDisposable
    { public ValueTask DisposeAsync() => ValueTask.CompletedTask; }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task.WaitAsync(TimeSpan.FromSeconds(5)); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    internal static async Task RunAsync()
    {
        var id = Enumerable.Range(1,16).Select(i => (byte)i).ToArray();
        var profile = new AuthorizedSessionProfileLab(42,id,[2,0,0,0,0,1],"org-a","hub-a");
        var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0),new(IPAddress.Loopback,443),
            "localhost",null!,null!,new("pending","org-a","hub-a","pending",1));
        foreach (bool activationAmbiguous in new[] { true, false })
        {
            var device = new Device { ActivationReplyLost = activationAmbiguous, RevokeReplyLost = !activationAmbiguous };
            var guard = new SessionOwnershipGuardLab(); var reports = new List<string>();
            await Reject<IOException>(SessionOrchestratorLab.RunCoreAsync(profile, options,
                () => new SessionControlLab(new DriverControlLab(device)),
                (_, _) => Task.FromResult<IAsyncDisposable>(new Transport()), CancellationToken.None,
                kernelReadiness: new Gate(), ownership: guard, report: reports.Add));
            Check(device.Disposed && device.KernelActive && device.Activations == 1 &&
                device.Revokes == (activationAmbiguous ? 0 : 1) &&
                reports.Last() == "session_quarantined reason=" + (activationAmbiguous ? "KVA1_ambiguous" : "KVX1_unconfirmed") &&
                (activationAmbiguous || reports.Contains("final_revoke_unconfirmed error_kind=io native_code=unavailable")),
                "quarantine not established after ambiguous kernel outcome");
            bool reopened = false;
            await Reject<InvalidOperationException>(SessionOrchestratorLab.RunCoreAsync(profile, options,
                () => { reopened = true; throw new Exception("device reopened"); },
                (_, _) => throw new Exception("network opened"), CancellationToken.None, ownership: guard));
            Check(!reopened, "quarantine allowed new control handle");
        }
        // Simulated fresh processes and both matching and changed PnP generation:
        // the currently unavailable recovery fence must refuse before binding.
        foreach (ulong generation in new[] { 5UL, 6UL })
        {
            var device = new Device { Generation = generation };
            await Reject<NotSupportedException>(SessionOrchestratorLab.RunCoreAsync(profile, options,
                () => new SessionControlLab(new DriverControlLab(device)),
                (_, _) => throw new Exception("network opened without reconciliation"), CancellationToken.None,
                kernelReadiness: new Gate(), ownership: new SessionOwnershipGuardLab(),
                recoveryFence: new UnavailableKernelRecoveryFenceLab()));
            Check(device.Disposed && device.Binds == 0 && device.Activations == 0,
                "generation alone allowed restart");
        }
        // A positively acknowledged KVX1 releases a distinct guard normally.
        var healthyGuard = new SessionOwnershipGuardLab();
        for (int i = 0; i < 2; i++)
        {
            var device = new Device(); var reports = new List<string>();
            var outcome = await SessionOrchestratorLab.RunCoreAsync(profile, options,
                () => new SessionControlLab(new DriverControlLab(device)),
                (_, _) => Task.FromResult<IAsyncDisposable>(new Transport()), CancellationToken.None,
                kernelReadiness: new Gate(), ownership: healthyGuard, report: reports.Add);
            Check(outcome == SessionResultLab.DriverDataUnavailable && !device.KernelActive && device.Revokes == 1 && reports.Contains("final_revoke_acknowledged"),
                "confirmed revocation did not release guard");
        }
        Console.WriteLine("OK: quarantaine KVA/KVX aux frontières IOCTL et garde de réconciliation après redémarrage simulé");
    }
}
