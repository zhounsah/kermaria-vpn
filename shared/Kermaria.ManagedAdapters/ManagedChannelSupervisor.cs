using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;

namespace Kermaria.ManagedAdapters;

public sealed record ManagedChannelEvent(string State, long Attempt, int ConsecutiveFailures,
    string Reason, int DelayMilliseconds = 0);

// One supervisor owns the connection loop. The callback indicates an authenticated
// WebSocket handshake with the expected subprotocol, not an operational VPN.
public sealed class ManagedChannelSupervisor
{
    private readonly Func<Action, CancellationToken, Task> connect;
    private readonly Func<Exception, bool> isChannelError;
    private readonly Action<ManagedChannelEvent> audit;
    private readonly Func<TimeSpan, CancellationToken, Task> delay;
    private readonly Func<int, int> randomBelow;

    public ManagedChannelSupervisor(Func<Action, CancellationToken, Task> connect,
        Func<Exception, bool> isChannelError, Action<ManagedChannelEvent> audit,
        Func<TimeSpan, CancellationToken, Task>? delay = null, Func<int, int>? randomBelow = null)
    {
        this.connect = connect;
        this.isChannelError = isChannelError;
        this.audit = audit;
        this.delay = delay ?? Task.Delay;
        this.randomBelow = randomBelow ?? RandomNumberGenerator.GetInt32;
    }

    public async Task RunAsync(CancellationToken stop)
    {
        long attempt = 0;
        int failures = 0;
        while (!stop.IsCancellationRequested)
        {
            if (attempt < long.MaxValue) attempt++;
            bool established = false;
            audit(new("attempt", attempt, failures, "none"));
            string reason;
            try
            {
                await connect(() =>
                {
                    if (established) throw new InvalidOperationException("Session déjà établie.");
                    established = true;
                    failures = 0;
                    audit(new("established", attempt, failures, "none"));
                }, stop);
                reason = established ? "remote_close" : "closed_before_establishment";
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                audit(new("stopped", attempt, failures, "caller_cancelled"));
                break;
            }
            catch (OperationCanceledException) { reason = "internal_cancellation"; }
            catch (Exception error) when (isChannelError(error)) { reason = ErrorType(error); }

            if (stop.IsCancellationRequested)
            {
                audit(new("stopped", attempt, failures, "caller_cancelled"));
                break;
            }
            failures = Math.Min(failures + 1, 31);
            int ceiling = (int)Math.Min(60000L, 1000L << Math.Min(failures - 1, 6));
            int lower = ceiling / 2;
            int range = ceiling - lower + 1;
            int sample = randomBelow(range);
            if (sample < 0 || sample >= range) throw new InvalidOperationException("Échantillon de temporisation invalide.");
            int milliseconds = lower + sample;
            audit(new(established ? "disconnected" : "failed", attempt, failures, reason, milliseconds));
            try { await delay(TimeSpan.FromMilliseconds(milliseconds), stop); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                audit(new("stopped", attempt, failures, "caller_cancelled"));
                break;
            }
        }
    }

    private static string ErrorType(Exception error) => error switch
    {
        WebSocketException => "websocket_error",
        HttpRequestException => "http_error",
        AuthenticationException => "tls_error",
        CryptographicException => "cryptographic_error",
        TimeoutException => "timeout",
        InvalidDataException => "invalid_data",
        UnauthorizedAccessException => "access_denied",
        IOException => "io_error",
        JsonException => "json_error",
        ArgumentException => "argument_error",
        InvalidOperationException => "invalid_state",
        _ => "other_error"
    };
}
