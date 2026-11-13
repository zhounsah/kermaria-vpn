using System.IO;
using Kermaria.Client;
using Kermaria.Client.Services;
using Kermaria.Client.ViewModels;

public static class PilotViewModelTests
{
    sealed class Fake : IPilotControlService
    {
        public readonly PilotProfile Profile = new("lab", "Lab", "Org", "Hub", 443, "host", "00-11-22-33-44-55", "ready");
        public string State = "Disconnected";
        public bool Fail;
        public bool DenyList;
        public bool FailStatus;
        public int Connects;
        public Guid? DisconnectSession;
        public bool DenyDisconnect;
        public bool IncludeOther;
        public Guid Session = Guid.NewGuid();
        public string ActiveProfileId = "lab";
        public TaskCompletionSource<PilotReply>? Pending;
        public Task<PilotReply> SendAsync(string operation, string? profileId = null, Guid? commandId = null, Guid? sessionId = null)
        {
            if (Fail) throw new IOException();
            if (operation == "status" && FailStatus) throw new IOException();
            if (operation == "connect") { Connects++; return Pending!.Task; }
            if (operation == "disconnect")
            {
                DisconnectSession = sessionId;
                return Task.FromResult(Reply(State) with { Result = DenyDisconnect ? "denied" : "accepted", ErrorCode = DenyDisconnect ? "denied" : null });
            }
            if (operation == "list" && DenyList) return Task.FromResult(Reply(State) with { Result = "denied" });
            return Task.FromResult(Reply(State, operation == "list" ? IncludeOther ? [Profile, Profile with { Id = "other", DisplayName = "Other" }] : [Profile] : []));
        }
        public PilotReply Reply(string state, PilotProfile[]? profiles = null) => new("accepted", state, DateTimeOffset.UtcNow, profiles ?? [], state is "Connected" or "Connecting" ? Session : null, null, state is "Connected" or "Connecting" ? ActiveProfileId : null);
    }
    static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    public static async Task RunAsync()
    {
        var service = new Fake();
        using var vm = new MainViewModel(service);
        var observations = new List<string>();
        vm.StateObserved += observations.Add;
        Check(vm.State == "Unavailable", "Initial state");
        Check(vm.ActiveProfileName == "Non disponible" && vm.AuthenticationText == "Non disponible" && vm.IpAddressText == "Non disponible", "Unavailable overview values");
        await vm.RefreshAsync();
        Check(vm.Profiles.Count == 1 && vm.State == "Disconnected", "Service list/status");
        Check(observations.SequenceEqual(["Disconnected"]), "Only verified status is observed");
        vm.SelectedProfile = new PilotProfile("lab", "Fake", "x", "x", 443, "x", "x", "ready");
        Check(!vm.ConnectCommand.CanExecute(null), "Local profile must not authorize connect");
        vm.SelectedProfile = vm.Profiles[0];
        Check(vm.SelectedProfileStateText == "Prêt localement" && vm.ActiveProfile is null && vm.ActiveServer == "Non disponible", "Readiness must not imply an active session");
        service.Pending = new();
        var first = vm.ConnectCommand.ExecuteAsync();
        await vm.ConnectCommand.ExecuteAsync();
        Check(service.Connects == 1 && vm.IsBusy && vm.State == "Disconnected", "Double click or premature state");
        Check(observations.SequenceEqual(["Disconnected"]), "Pending command must not notify");
        service.Pending.SetResult(service.Reply("Connected"));
        await first;
        Check(vm.State == "Disconnected", "Accepted command is not status");
        Check(observations.SequenceEqual(["Disconnected", "Disconnected"]), "Command result must not notify Connected");
        service.State = "Connected";
        await vm.RefreshAsync();
        Check(vm.State == "Connected" && vm.DisconnectCommand.CanExecute(null), "Status owns Connected");
        Check(vm.ActiveProfileName == "Lab" && vm.ActiveServer == "host:443" && vm.ActiveOrganization == "Org" && vm.ActiveHub == "Hub", "Active data must come from listed profile");
        Check(vm.SelectedProfileStateText == "Connecté" && vm.AuthenticationText == "Non disponible" && vm.SessionDurationText == "Non disponible" && vm.SentBytesText == "Non disponible" && vm.ReceivedBytesText == "Non disponible" && vm.LatencyText == "Non disponible", "Unreported session values must remain unavailable");
        Check(observations.Last() == "Connected", "Verified status is observed");
        service.IncludeOther = true;
        await vm.RefreshAsync();
        vm.SelectedProfile = vm.Profiles[1];
        Check(vm.ActiveProfileName == "Lab" && vm.SelectedProfileStateText == "Prêt localement" && !vm.ConnectCommand.CanExecute(null) && !vm.DisconnectCommand.CanExecute(null), "Selected profile must not be confused with active session");
        await vm.RefreshAsync();
        Check(vm.SelectedProfile?.Id == "other" && vm.SelectedProfileServer == "host:443" && vm.ActiveProfileName == "Lab", "Refresh must preserve the user's selected profile independently of the active session");
        vm.SelectedProfile = vm.Profiles[0];
        service.ActiveProfileId = "not-listed";
        await vm.RefreshAsync();
        Check(vm.ActiveProfile is null && vm.ActiveProfileName == "Non disponible" && !vm.DisconnectCommand.CanExecute(null), "Unlisted active profile must not be inferred or selected");
        service.ActiveProfileId = "lab";
        await vm.RefreshAsync();
        service.Pending = new();
        service.State = "Disconnected";
        await vm.RefreshAsync();
        var accepted = vm.ConnectCommand.ExecuteAsync();
        service.FailStatus = true;
        service.Pending.SetResult(service.Reply("Connected"));
        await accepted;
        Check(vm.State == "Unavailable" && vm.Message.Contains("acceptée") && !vm.ConnectCommand.CanExecute(null), "Accepted command followed by unavailable status must not imply connection");
        service.FailStatus = false;
        service.State = "Connected";
        await vm.RefreshAsync();
        Check(vm.State == "Connected" && vm.Message == "", "Successful refresh resolves unavailable status message");
        service.DenyDisconnect = true;
        await vm.DisconnectCommand.ExecuteAsync();
        Check(service.DisconnectSession == service.Session && vm.State == "Connected" && vm.Message.Contains("denied"), "Disconnect session or denial");
        vm.ChangeLanguageCommand.Execute(null);
        Check(vm.StatusText == "Connected" && vm.AuthenticationText == "Unavailable" && vm.SelectedProfileStateText == "Connected", "English translation");
        Check(!string.IsNullOrWhiteSpace(vm.LocalWindowsIdentity), "Local Windows identity is displayed or unavailable");
        service.Fail = true;
        await vm.RefreshAsync();
        Check(vm.State == "Unavailable" && vm.Profiles.Count == 0 && vm.ActiveProfileName == "Unavailable" && !vm.DisconnectCommand.CanExecute(null), "Absent service");
        Check(observations.Last() == "Unavailable", "Unavailable is observed");
        service.Fail = false;
        service.DenyList = true;
        await vm.RefreshAsync();
        Check(vm.State == "Unavailable" && vm.Profiles.Count == 0, "Denied list must fail closed without crashing the window");
        var count = observations.Count;
        vm.Dispose();
        Check(observations.Count == count, "Dispose must not produce notification");
    }
}
