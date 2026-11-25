using System.Net.Sockets;

namespace Kermaria.ServerProduction;

internal static class VipIngressSupervisor
{
    private static readonly TimeSpan CheckInterval = TimeSpan.FromMilliseconds(150);

    internal static async Task RunAsync(Func<Guid?> readActivation,
        Func<Guid, CancellationToken, Task> runRelay, CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                if (readActivation() is { } activation)
                {
                    using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
                    var relay = runRelay(activation, lifetime.Token);
                    var lost = WaitForLossAsync(readActivation, activation, lifetime.Token);
                    var first = await Task.WhenAny(relay, lost);
                    try
                    {
                        lifetime.Cancel();
                        await Task.WhenAll(relay, lost);
                    }
                    catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
                    catch (SocketException error) when (error.SocketErrorCode == SocketError.AddressNotAvailable &&
                        readActivation() != activation) { /* The address was withdrawn between activation and binding. */ }
                    if (first == relay && relay.IsCompletedSuccessfully && !stop.IsCancellationRequested && readActivation() == activation)
                        throw new InvalidOperationException("Ingress VIP relay stopped while its activation was current.");
                }
                await Task.Delay(CheckInterval, stop);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    private static async Task WaitForLossAsync(Func<Guid?> readActivation, Guid activation, CancellationToken stop)
    {
        while (readActivation() == activation)
            await Task.Delay(CheckInterval, stop);
    }
}
