namespace Kermaria.NativeVpn.Ras;

// A missing status row is transient only while this exact dial handle has a
// callback-confirmed, nonterminal negotiation. It never becomes Connected here.
internal sealed class RasDialProgress
{
    private readonly object gate = new();
    private nint handle;
    private uint state, error;
    private int count;
    private bool terminal;

    internal uint Record(nint connection, uint nextState, uint nextError)
    {
        lock (gate)
        {
            count++;
            handle = connection;
            state = nextState;
            if (nextError != 0 && error == 0) error = nextError;
            terminal |= nextState >= 0x1000 || nextError != 0;
        }
        // RASDIALFUNC2 returns DWORD: zero would stop notifications.
        return 1;
    }

    internal bool AwaitingPublication(nint connection)
    {
        lock (gate) return count > 0 && connection != 0 && handle == connection && !terminal && error == 0;
    }
    internal uint Error { get { lock (gate) return error; } }
    internal string Diagnostic { get { lock (gate) return $"callbacks={count};last_state={state};last_error={error}"; } }
}
