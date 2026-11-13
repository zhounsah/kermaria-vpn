namespace Kermaria.QuicActive;

public static class ShutdownProtocol
{
    public static async Task StopAsync(Stream input, Task exit, Task drain, Action terminateJob, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            await input.WriteAsync(new byte[] { 1 }, deadline.Token).AsTask().WaitAsync(deadline.Token);
            await input.FlushAsync(deadline.Token).WaitAsync(deadline.Token);
            await exit.WaitAsync(deadline.Token);
            await drain.WaitAsync(deadline.Token);
        }
        catch
        {
            terminateJob();
            throw;
        }
    }
}
