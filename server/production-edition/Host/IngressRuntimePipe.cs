using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Kermaria.Configuration;
using Kermaria.TcpIngress;

// Optional local diagnostics. This endpoint has no command or mutation handler.
internal static class IngressRuntimePipe
{
    internal static async Task RunAsync(string digest, IReadOnlyList<string> backendIds,
        Func<AdmissionIngress?> readActive, CancellationToken stop)
    {
        try
        {
            var acl = new PipeSecurity();
            acl.SetAccessRuleProtection(true, false);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));
            await using var pipe = NamedPipeServerStreamAcl.Create(
                IngressRuntimeProtocol.PipeName(digest, Environment.ProcessId), PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, acl);

            IngressRuntimeStatus? Capture()
            {
                try
                {
                    var relay = readActive();
                    if (relay is null) return null;
                    var observation = relay.ReadRoutingObservation();
                    var backends = observation.Backends.ToDictionary(b => b.BackendId, StringComparer.Ordinal);
                    if (!ReferenceEquals(relay, readActive()) || backends.Count != backendIds.Count ||
                        !backendIds.All(backends.ContainsKey)) return null;
                    return new IngressRuntimeStatus(IngressRuntimeProtocol.Schema, digest.ToLowerInvariant(),
                        observation.ObservedAtUtc, observation.ListenerBound, observation.SelectionReady,
                        observation.PreferredBackendId, observation.PreferenceRevision,
                        backendIds.Select(id => backends[id]).Select(b => new IngressRuntimeBackend(
                            b.BackendId, b.Ready, b.ActiveRelays, b.ObservationAgeMs)).ToArray());
                }
                catch (Exception) { return null; }
            }
            await ServeAsync(pipe, Capture, stop).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception)
        {
            // A broken diagnostics channel must not terminate a healthy relay or expose secrets.
            Console.Error.WriteLine("Ingress runtime observation pipe unavailable");
        }
    }

    internal static async Task ServeAsync(NamedPipeServerStream pipe, Func<IngressRuntimeStatus?> capture, CancellationToken stop)
    {
        Task<IngressRuntimeStatus?>? observationTask = null;
        while (!stop.IsCancellationRequested)
        {
            await pipe.WaitForConnectionAsync(stop).ConfigureAwait(false);
            try
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                deadline.CancelAfter(TimeSpan.FromSeconds(2));
                await IngressRuntimeProtocol.ReadRequestAsync(pipe, deadline.Token).ConfigureAwait(false);
                IngressRuntimeStatus? status = null;
                // A stalled observation must neither block request deadlines nor spawn unbounded workers.
                if (observationTask is null || observationTask.IsCompleted)
                {
                    observationTask = Task.Run(capture, CancellationToken.None);
                    status = await observationTask.WaitAsync(deadline.Token).ConfigureAwait(false);
                }
                await IngressRuntimeProtocol.WriteFrameAsync(pipe, status, deadline.Token).ConfigureAwait(false);
                // Keep the instance connected until the reader closes it: Disconnect can discard
                // unread Windows pipe buffers. Any extra byte terminates the exchange, never a command.
                await pipe.ReadAsync(new byte[1], deadline.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException) { }
            finally
            {
                // EOF after a normal Windows client close marks the pipe broken and
                // makes IsConnected false. Disconnect also rearms that state.
                pipe.Disconnect();
            }
        }
    }
}
