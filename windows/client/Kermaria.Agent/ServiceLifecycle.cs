namespace Kermaria.Client;

// Serializes SCM state transitions so a stop during startup cannot be followed by RUNNING.
public sealed class ServiceLifecycle
{
    private readonly object gate = new();
    private bool stopping;
    private bool finished;

    public bool Start(Task agent, Action reportRunning)
    {
        lock (gate)
        {
            if (stopping || finished) return false;
            // Propagate an initial failure before reporting RUNNING.
            if (agent.IsCompleted)
            {
                agent.GetAwaiter().GetResult();
                throw new InvalidOperationException("Agent stopped before service startup");
            }
            reportRunning();
            return true;
        }
    }

    public uint Run(Task agent, Action reportRunning, CancellationToken stop, TimeSpan? shutdownTimeout = null)
    {
        try
        {
            Start(agent, reportRunning);
            // The SCM must not wait indefinitely for a broken worker after a stop request.
            if (!agent.IsCompleted && stop.CanBeCanceled)
            {
                var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var registration = stop.Register(() => stopped.TrySetResult());
                Task.WhenAny(agent, stopped.Task).GetAwaiter().GetResult();
                if (stop.IsCancellationRequested && !agent.IsCompleted &&
                    Task.WhenAny(agent, Task.Delay(shutdownTimeout ?? TimeSpan.FromSeconds(5))).GetAwaiter().GetResult() != agent)
                    return 1064;
            }
            agent.GetAwaiter().GetResult();
            return stop.IsCancellationRequested ? 0u : 1064u;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
        catch (Exception) { return 1064; }
    }

    public void Finish(Action reportStopped)
    {
        lock (gate)
        {
            if (finished) return;
            finished = true;
            reportStopped();
        }
    }

    public void Stop(Action reportPending, Action cancel)
    {
        lock (gate)
        {
            if (stopping || finished) return;
            stopping = true;
            try { reportPending(); }
            finally { cancel(); }
        }
    }
}
