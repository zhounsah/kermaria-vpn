using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.Extensions.Logging;

internal static class BrokerLogTests
{
    internal static async Task Run()
    {
        var logger = new CaptureLogger();
        var method = typeof(CommercialDirectoryAuthenticationApi).GetMethod("VerifyPipeRequestLogged",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        string root = Path.GetFullPath(Path.Combine(".tmp", "kvp-broker-log-" + Guid.NewGuid().ToString("N")));
        var store = new ConfigurationStore(root);
        store.Commit(ProductConfiguration.Empty with { Organizations = [new("fixture", "Fixture")],
            Hubs = [new("hub", "fixture")] }, 0, "fixture", "test scope");
        new LocalHubAccounts(root).Commit("fixture", "hub", new([], [new("alice", true, [], ["l3"], [], "fixture-password-123")]),
            0, store, "fixture", "test account");
        byte[] token = Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        using (var file = DirectoryAuthenticationStore.PrivateFile(Path.Combine(root, "engine-authentication.token")))
        { file.Write(token); file.Flush(true); }
        byte[] valid = JsonSerializer.SerializeToUtf8Bytes(new { token = Encoding.ASCII.GetString(token), organizationId = "fixture",
            hubId = "hub", layer = 3, username = "local\\alice", password = "fixture-password-123" });
        byte[] accepted = await (Task<byte[]>)method.Invoke(null, [valid, store, root, null, logger])!;
        using (var response = JsonDocument.Parse(accepted))
            if (!response.RootElement.GetProperty("authenticated").GetBoolean()) throw new Exception("Valid request denied");
        CryptographicOperations.ZeroMemory(token);
        CryptographicOperations.ZeroMemory(valid);
        byte[] body = Encoding.UTF8.GetBytes("{\"password\":\"fixture-secret\",\"token\":\"fixture-token\"}");
        for (int i = 0; i < 40; i++)
        {
            byte[] result = await (Task<byte[]>)method.Invoke(null, [body, store, root, null, logger])!;
            using var response = JsonDocument.Parse(result);
            if (response.RootElement.GetProperty("authenticated").GetBoolean()) throw new Exception("Malformed request accepted");
        }
        if (logger.Messages.Count != 30 || logger.Messages[0] != "Directory broker authentication outcome: accepted" ||
            logger.Messages.Skip(1).Any(message => message != "Directory broker authentication outcome: denied"))
            throw new Exception("Broker log was not bounded or contained unexpected data");
        Console.WriteLine("PASS broker log: accepted and denied requests, 30/window bound, fixed content without secrets");
    }

    sealed class CaptureLogger : ILogger
    {
        internal List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (exception is not null) throw new Exception("Exception reached broker log");
            Messages.Add(formatter(state, exception));
        }
    }
}
