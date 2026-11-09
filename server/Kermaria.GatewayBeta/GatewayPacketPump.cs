using Kermaria.Agent;

namespace Kermaria.GatewayBeta;

// Le contrat d'autorisation est fourni par l'orchestrateur : il doit vérifier le grant,
// l'admission KVP3 et les certificats avant chaque E/S. Le codec refuse les paquets hors politique.
internal interface IGatewayTransport : IAsyncDisposable
{
    ValueTask<byte[]?> ReadAsync(CancellationToken cancellation);
    ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken cancellation);
}

internal interface IGatewayDevice : IDisposable
{
    ValueTask<byte[]> ReadAsync(CancellationToken cancellation);
    byte[]? TryRead();
    bool Write(byte[] packet);
}

internal static class GatewayPacketPump
{
    internal static async Task RunAsync(IGatewayTransport transport, IGatewayDevice device,
        Func<byte[], byte[]> decodeClient, Func<byte[], byte[]> encodeReturn,
        Action checkAuthorization, Action<bool> readiness, CancellationToken cancellation, Action<string>? rejected = null)
    {
        ArgumentNullException.ThrowIfNull(transport); ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(decodeClient); ArgumentNullException.ThrowIfNull(encodeReturn);
        ArgumentNullException.ThrowIfNull(checkAuthorization); ArgumentNullException.ThrowIfNull(readiness);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        void Check() { stop.Token.ThrowIfCancellationRequested(); checkAuthorization(); }
        async Task FromClient()
        {
            await Task.Yield();
            while (true)
            {
                Check();
                byte[] frame = await transport.ReadAsync(stop.Token).ConfigureAwait(false) ?? throw new EndOfStreamException("Transport fermé");
                Check();
                byte[] packet;
                try { packet = decodeClient(frame); }
                catch (InvalidDataException) { rejected?.Invoke("incoming_policy_denied"); continue; }
                Check();
                if (!device.Write(packet)) throw new IOException("Anneau Wintun plein");
            }
        }
        async Task ToClient()
        {
            await Task.Yield();
            while (true)
            {
                Check();
                byte[] packet = await device.ReadAsync(stop.Token).ConfigureAwait(false);
                Check();
                var frames = new List<ReadOnlyMemory<byte>>(QuicFrameCodecLab.MaximumBatchFrames);
                int inspected = 0;
                do
                {
                    Check();
                    try { frames.Add(encodeReturn(packet)); }
                    catch (InvalidDataException) { rejected?.Invoke("outgoing_policy_denied"); }
                    inspected++;
                    if (inspected == QuicFrameCodecLab.MaximumBatchFrames) break;
                    Check();
                    byte[]? next = device.TryRead();
                    if (next is null) break;
                    packet = next;
                } while (true);
                if (frames.Count == 0) continue;
                Check();
                await transport.WriteBatchAsync(frames, stop.Token).ConfigureAwait(false);
            }
        }
        async Task Watch()
        {
            await Task.Yield();
            while (true) { Check(); await Task.Delay(100, stop.Token).ConfigureAwait(false); }
        }
        Check();
        Task incoming = FromClient(), outgoing = ToClient(), watch = Watch();
        try
        {
            readiness(true);
            await await Task.WhenAny(incoming, outgoing, watch).ConfigureAwait(false);
            throw new IOException("Une pompe de passerelle s'est arrêtée");
        }
        finally
        {
            try { readiness(false); }
            finally
            {
                stop.Cancel();
                // L'appelant ne libère transport et Wintun qu'après le drainage.
                try { await Task.WhenAll(incoming, outgoing, watch).ConfigureAwait(false); } catch { }
            }
        }
    }
}
