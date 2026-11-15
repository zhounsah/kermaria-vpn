using System.Net.WebSockets;

namespace Kermaria.Agent;

// Byte stream over binary WebSocket messages. No TLS or VPN authentication here.
internal sealed class WebSocketDataStream : Stream
{
    internal const int DefaultMaximumMessageBytes = 64 * 1024;
    private readonly WebSocket socket;
    private readonly int maximumMessageBytes;
    private readonly SemaphoreSlim readGate = new(1, 1), writeGate = new(1, 1);
    private byte[]? message;
    private int messageOffset, messageLength, closed;

    internal WebSocketDataStream(WebSocket socket, int maximumMessageBytes = DefaultMaximumMessageBytes)
    {
        ArgumentNullException.ThrowIfNull(socket);
        if (socket.State != WebSocketState.Open) throw new ArgumentException("WebSocket non ouvert", nameof(socket));
        if (maximumMessageBytes < 1 || maximumMessageBytes > DefaultMaximumMessageBytes)
            throw new ArgumentOutOfRangeException(nameof(maximumMessageBytes));
        this.socket = socket;
        this.maximumMessageBytes = maximumMessageBytes;
    }

    public override bool CanRead => Volatile.Read(ref closed) == 0;
    public override bool CanWrite => Volatile.Read(ref closed) == 0;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty) return 0;
        await readGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureOpen();
            try
            {
                if (messageOffset == messageLength)
                {
                    message ??= new byte[maximumMessageBytes + 1];
                    messageOffset = messageLength = 0;
                    for (int empty = 0; ; )
                    {
                        var result = await socket.ReceiveAsync(message.AsMemory(messageLength), cancellationToken).ConfigureAwait(false);
                        if (result.MessageType == WebSocketMessageType.Close) { Abort(); return 0; }
                        if (result.MessageType != WebSocketMessageType.Binary) throw new InvalidDataException("Message WebSocket non binaire");
                        messageLength += result.Count;
                        if (messageLength > maximumMessageBytes) throw new InvalidDataException("Message WebSocket trop volumineux");
                        if (result.EndOfMessage && messageLength != 0) break;
                        if (result.Count == 0 && ++empty >= 64) throw new InvalidDataException("Trop de fragments WebSocket vides");
                    }
                }
                int count = Math.Min(buffer.Length, messageLength - messageOffset);
                message!.AsMemory(messageOffset, count).CopyTo(buffer);
                messageOffset += count;
                return count;
            }
            catch { Abort(); throw; }
        }
        finally { readGate.Release(); }
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty) return;
        await writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureOpen();
            try
            {
                while (!buffer.IsEmpty)
                {
                    int count = Math.Min(buffer.Length, maximumMessageBytes);
                    await socket.SendAsync(buffer[..count], WebSocketMessageType.Binary, true, cancellationToken).ConfigureAwait(false);
                    buffer = buffer[count..];
                }
            }
            catch { Abort(); throw; }
        }
        finally { writeGate.Release(); }
    }

    private void EnsureOpen() { if (Volatile.Read(ref closed) != 0) throw new ObjectDisposedException(nameof(WebSocketDataStream)); }
    private void Abort() { if (Interlocked.Exchange(ref closed, 1) == 0) { socket.Abort(); socket.Dispose(); } }
    protected override void Dispose(bool disposing) { if (disposing) Abort(); base.Dispose(disposing); }
    public override ValueTask DisposeAsync() { Abort(); GC.SuppressFinalize(this); return ValueTask.CompletedTask; }
}
