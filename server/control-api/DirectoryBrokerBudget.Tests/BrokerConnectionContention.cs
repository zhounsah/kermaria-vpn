using System.IO.Pipes;
using System.Reflection;

// A private fixture of the listener/permit ordering, not the product listener:
// no product pipe, token, process identity or security checks are bypassed.
internal static class BrokerConnectionContention
{
    internal static async Task Run()
    {
        if (!OperatingSystem.IsWindows()) { Console.WriteLine("SKIP contention fixture requires Windows named pipes"); return; }
        var service = new CommercialDirectoryPipeService("fixture-unused", null!);
        var slots = (SemaphoreSlim?)typeof(CommercialDirectoryPipeService)
            .GetField("clients", BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(service)
            ?? throw new Exception("Product connection limiter unavailable");
        if (slots.CurrentCount != 8) throw new Exception("Product connection limit changed");
        string name = "kvp-broker-contention-fixture-" + Guid.NewGuid().ToString("N");
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var accepted = new List<NamedPipeServerStream>();
        var clients = new List<NamedPipeClientStream>();
        NamedPipeServerStream? listener = null;
        bool held = false;
        try
        {
            NamedPipeServerStream Listen() => new(name, PipeDirection.InOut, 9, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, 8192, 4096);
            listener = Listen();
            // Two monitored access channels and six admission clients occupy all permits.
            for (int i = 0; i < 8; i++)
            {
                await slots.WaitAsync(stop.Token); held = true;
                Task accept = listener.WaitForConnectionAsync(stop.Token);
                var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                clients.Add(client);
                await client.ConnectAsync(stop.Token); await accept;
                accepted.Add(listener); listener = Listen(); held = false;
            }
            if (slots.CurrentCount != 0 || accepted.Count != 8) throw new Exception("Eight permits not occupied");
            // As in ExecuteAsync, no accept begins until a permit is available.
            Task waitPermit = slots.WaitAsync(stop.Token);
            var ninth = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            clients.Add(ninth);
            await ninth.ConnectAsync(stop.Token);
            if (waitPermit.IsCompleted) throw new Exception("Ninth connection acquired a full limiter");
            using var tenth = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            try { await tenth.ConnectAsync(250, stop.Token); throw new Exception("Tenth pipe instance unexpectedly connected"); }
            catch (TimeoutException) { }
            await ninth.WriteAsync(new byte[] { 0x42 }, stop.Token);
            byte[] result = new byte[1];
            Task response = ninth.ReadExactlyAsync(result, stop.Token).AsTask();
            if (await Task.WhenAny(response, Task.Delay(250, stop.Token)) == response)
                throw new Exception("Unserved ninth connection received a response");
            // Completion of one admission frees one permit, then the pending client is served.
            accepted[2].Dispose(); accepted.RemoveAt(2); slots.Release();
            await waitPermit; held = true;
            await listener.WaitForConnectionAsync(stop.Token);
            byte[] request = new byte[1];
            await listener.ReadExactlyAsync(request, stop.Token);
            if (request[0] != 0x42) throw new Exception("Pending request changed");
            await listener.WriteAsync(new byte[] { 0x24 }, stop.Token);
            await response;
            if (result[0] != 0x24) throw new Exception("Pending request not served after release");
            Console.WriteLine("PASS product eight-permit limiter and fixture listener: two persistent + six admissions, ninth connected but unserved, tenth timed out until release");
        }
        finally
        {
            listener?.Dispose();
            foreach (var pipe in accepted) { pipe.Dispose(); slots.Release(); }
            if (held) slots.Release();
            foreach (var client in clients) client.Dispose();
            service.Dispose();
        }
    }
}
