using Kermaria.Client;
using Kermaria.Client.Services;
using Kermaria.Client.ViewModels;

public static class CommercialNeutralClientTests
{
    private sealed class EmptyService : IPilotControlService
    {
        public int Calls;
        public Task<PilotReply> SendAsync(string operation, string? profileId = null, Guid? commandId = null, Guid? sessionId = null)
        {
            Calls++;
            if (operation is not ("status" or "list")) throw new Exception("Unexpected service call: " + operation);
            return Task.FromResult(new PilotReply("accepted", "Disconnected", DateTimeOffset.UtcNow, [], null, null, null));
        }
    }

    public static async Task RunAsync()
    {
        var service = new EmptyService();
        using var vm = new MainViewModel(service);
        if (vm.Profiles.Count != 0 || vm.SelectedProfile is not null || vm.State != "Unavailable" || vm.ConnectCommand.CanExecute(null))
            throw new Exception("An unconfigured client must not authorize a connection");
        await vm.RefreshAsync();
        if (service.Calls != 2 || vm.Profiles.Count != 0 || vm.SelectedProfile is not null || vm.ConnectCommand.CanExecute(null))
            throw new Exception("Empty service inventory must not authorize a connection");
        await vm.ConnectCommand.ExecuteAsync();
        if (service.Calls != 2) throw new Exception("Empty inventory must not send a connection request");
        if (new ReconnectPlan(Array.Empty<string>()).Next(true) is not null)
            throw new Exception("An empty configuration must not schedule a connection");
        var demo = MockWindow.CreateDemoConnections();
        if (demo.Count == 0 || demo.Any(p => p.State != "Déconnecté" || !p.Server.EndsWith(".invalid", StringComparison.Ordinal)))
            throw new Exception("Demo profiles must start disconnected and use reserved endpoints");
        Console.WriteLine("OK: unconfigured client denies connection; demo profiles start disconnected");
    }
}
