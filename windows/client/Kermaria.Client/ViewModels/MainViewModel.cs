using System.ComponentModel;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Kermaria.Client.Services;

namespace Kermaria.Client.ViewModels;

/// <summary>Contrat de liaison WPF : profils retournés par list, état issu de status, commandes asynchrones et textes FR/EN.</summary>
public sealed class MainViewModel : INotifyPropertyChanged, IDisposable
{
    readonly IPilotControlService service;
    PilotReply? snapshot;
    PilotProfile[] profiles = [];
    PilotProfile? selectedProfile;
    bool busy, english, disposed;
    string? messageCode;
    bool commandUnconfirmed;
    bool statusUnconfirmed;

    public MainViewModel(IPilotControlService? service = null)
    {
        this.service = service ?? new PilotControlService();
        RefreshCommand = new(RefreshAsync, () => !busy && !disposed);
        ConnectCommand = new(() => ExecuteAsync(true), CanConnect);
        DisconnectCommand = new(() => ExecuteAsync(false), CanDisconnect);
        ChangeLanguageCommand = new RelayCommand(() => { english = !english; NotifyAll(); });
    }
    public event PropertyChangedEventHandler? PropertyChanged;
    /// <summary>État reçu de status vérifié ou indisponibilité du canal, jamais réponse de commande.</summary>
    public event Action<string>? StateObserved;
    public IReadOnlyList<PilotProfile> Profiles => profiles;
    public PilotProfile? SelectedProfile
    {
        get => selectedProfile;
        set { selectedProfile = value is null ? null : profiles.FirstOrDefault(p => ReferenceEquals(p, value)); NotifyAll(); }
    }
    public string State => snapshot?.State ?? "Unavailable";
    public bool IsBusy => busy;
    public bool IsEnglish { get => english; set { if (english == value) return; english = value; NotifyAll(); } }
    public AsyncCommand RefreshCommand { get; }
    public AsyncCommand ConnectCommand { get; }
    public AsyncCommand DisconnectCommand { get; }
    public RelayCommand ChangeLanguageCommand { get; }
    string T(string fr, string en) => english ? en : fr;
    public string LanguageText => english ? "Français" : "English";
    public string RefreshText => T("Actualiser", "Refresh");
    public string ProfilesTitle => T("Profils autorisés par le service", "Profiles authorized by the service");
    // Static labels, not an inventory returned by the service. IPC v1 has no provider operation.
    public IReadOnlyList<string> ProtocolCatalog { get; } = Array.AsReadOnly(new[] { "QUIC", "IKEv2", "L2TP/IPsec", "OpenVPN", "SSTP", "WireGuard" });
    public string ProtocolCatalogTitle => T("Protocoles", "Protocols");
    public string ProtocolCatalogExplanation => T("Liste indicative. Le service ne fournit pas l’état des protocoles ; leur disponibilité et leur configuration ne sont pas vérifiées.", "Reference list. The service does not report protocol states; availability and configuration are unverified.");
    public string ProtocolUnavailableText => T("Indisponible", "Unavailable");
    public string ConnectText => T("Connecter", "Connect");
    public string DisconnectText => T("Déconnecter", "Disconnect");
    public string OpenText => T("Ouvrir", "Open");
    public string StatusText => State switch {
        "Disconnected" => T("Déconnecté", "Disconnected"), "Connecting" => T("Connexion en cours", "Connecting"),
        "Connected" => T("Connecté", "Connected"), "Disconnecting" => T("Déconnexion en cours", "Disconnecting"),
        "Error" => T("Erreur", "Error"), "Quarantine" => T("Quarantaine", "Quarantine"),
        _ => T("Service indisponible", "Service unavailable") };
    // Le statut désigne la session ; seule la liste vérifiée fournit les détails du profil.
    public PilotProfile? ActiveProfile => snapshot?.SessionId is not null && State is "Connecting" or "Connected" or "Disconnecting"
        ? profiles.FirstOrDefault(p => p.Id == snapshot.ProfileId) : null;
    public string UnavailableText => T("Non disponible", "Unavailable");
    public string ActiveProfileName => ActiveProfile?.DisplayName ?? UnavailableText;
    public string ActiveServer => ActiveProfile is { } p ? ServerEndpoint(p) : UnavailableText;
    public string ActiveOrganization => ActiveProfile?.Organization ?? UnavailableText;
    public string ActiveHub => ActiveProfile?.Hub ?? UnavailableText;
    // L'IPC ne fournit ni méthode d'authentification ni mesures de session.
    public string AuthenticationText => UnavailableText;
    public string SessionDurationText => UnavailableText;
    public string IpAddressText => UnavailableText;
    public string SentBytesText => UnavailableText;
    public string ReceivedBytesText => UnavailableText;
    public string LatencyText => UnavailableText;
    /// <summary>Compte Windows du processus local, sans rapport supposé avec l'identité VPN.</summary>
    public string LocalWindowsIdentity
    {
        get
        {
            try { using var identity = WindowsIdentity.GetCurrent(); return string.IsNullOrWhiteSpace(identity.Name) ? UnavailableText : identity.Name; }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or System.ComponentModel.Win32Exception) { return UnavailableText; }
        }
    }
    public string SelectedProfileStateText => SelectedProfile is null ? UnavailableText :
        ActiveProfile?.Id == SelectedProfile.Id ? StatusText : SelectedProfile.Readiness switch
        {
            "ready" => T("Prêt localement", "Locally ready"),
            "unavailable" => T("Indisponible", "Unavailable"),
            "expired" => T("Expiré", "Expired"),
            "invalid" => T("Invalide", "Invalid"),
            _ => UnavailableText
        };
    public string SelectedProfileName => SelectedProfile?.DisplayName ?? UnavailableText;
    public string SelectedProfileOrganization => SelectedProfile?.Organization ?? UnavailableText;
    public string SelectedProfileHub => SelectedProfile?.Hub ?? UnavailableText;
    public string SelectedProfileServer => SelectedProfile is { } p ? ServerEndpoint(p) : UnavailableText;
    static string ServerEndpoint(PilotProfile profile) => profile.TransportPort is { } port
        ? $"{profile.ServerName}:{port}" : profile.ServerName;
    public string SelectedProfileMac => SelectedProfile?.Mac ?? UnavailableText;
    public string TransportText => State=="Connected" ? snapshot?.Transport switch {"quic_udp"=>"QUIC/UDP","tls_tcp"=>"TLS/TCP",_=>UnavailableText}:UnavailableText;
    public string DetailText => snapshot is null ? T("Service inaccessible ou réponse non vérifiable.", "Service unreachable or response cannot be verified.") :
        T("État observé à ", "State observed at ") + snapshot.ObservedAtUtc.ToLocalTime().ToString("T") + (snapshot.ErrorCode is null ? "" : " — " + snapshot.ErrorCode) + (State=="Connected" ? T(" — Transport utilisé : "," — Active transport: ")+TransportText : "");
    public string ProfileDetailText
    {
        get
        {
            var selected = SelectedProfile;
            var detail = selected is null ? T("Sélectionnez un profil autorisé.", "Select an authorized profile.") :
                $"{selected.Organization} — {selected.Hub} — {ServerEndpoint(selected)} — {selected.Mac} — {selected.Readiness}";
            var active = profiles.FirstOrDefault(p => p.Id == snapshot?.ProfileId);
            if (active is not null && State is "Connecting" or "Connected" or "Disconnecting")
                detail += "\n" + T("Session réelle : ", "Actual session: ") + $"{active.DisplayName} — {ServerEndpoint(active)} — {active.Mac}";
            return detail;
        }
    }
    public string Message => commandUnconfirmed ? T("Résultat de la commande inconnu. Actualisez l’état avant toute nouvelle action.", "Command outcome unknown. Refresh the state before another action.") :
        statusUnconfirmed ? T("Commande acceptée, mais état actuel indisponible. Actualisez pour le vérifier.", "Command accepted, but the current state is unavailable. Refresh to check it.") :
        messageCode is null ? "" : ErrorText(messageCode) + " (" + messageCode + ")";
    string ErrorText(string code) => code switch
    {
        "denied" => T("Commande refusée par le service.", "Command denied by the service."),
        "profile_not_ready" => T("Le profil n’est pas prêt localement.", "The profile is not locally ready."),
        "session_active" => T("Une session est déjà active.", "A session is already active."),
        "session_mismatch" => T("La session a changé. Actualisez l’état.", "The session has changed. Refresh the state."),
        "command_reused" => T("Identifiant de commande déjà utilisé.", "Command identifier already used."),
        "quarantine" => T("Session en quarantaine : reconnexion indisponible.", "Session quarantined: reconnection unavailable."),
        _ => T("Commande refusée ou en erreur.", "Command denied or failed.")
    };
    bool CanConnect() => !busy && !disposed && SelectedProfile?.Readiness == "ready" && State is "Disconnected" or "Error";
    bool CanDisconnect() => !busy && !disposed && SelectedProfile is not null && SelectedProfile.Id == snapshot?.ProfileId && snapshot.SessionId is not null && State is "Connecting" or "Connected";
    static bool IsUnavailable(Exception ex) => ex is IOException or InvalidDataException or UnauthorizedAccessException or TimeoutException or OperationCanceledException or JsonException or FormatException or System.ComponentModel.Win32Exception or DecoderFallbackException;
    void NotifyAll()
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
        RefreshCommand.RaiseCanExecuteChanged(); ConnectCommand.RaiseCanExecuteChanged(); DisconnectCommand.RaiseCanExecuteChanged();
    }
    void Unavailable() { snapshot = null; profiles = []; selectedProfile = null; }
    public async Task RefreshAsync()
    {
        if (busy || disposed) return;
        busy = true; NotifyAll();
        try { await RefreshCoreAsync(); }
        finally { busy = false; if (!disposed) NotifyAll(); }
    }
    async Task<bool> RefreshCoreAsync()
    {
        try
        {
            var list = await service.SendAsync("list");
            var state = await service.SendAsync("status");
            if (list.Result != "accepted" || state.Result != "accepted") throw new InvalidDataException("Access denied");
            if (disposed) return false;
            var previous = selectedProfile?.Id;
            profiles = list.Profiles.ToArray();
            selectedProfile = profiles.FirstOrDefault(p => p.Id == previous)
                ?? (previous is null ? profiles.FirstOrDefault(p => p.Id == state.ProfileId) : null);
            snapshot = state;
            statusUnconfirmed = false;
            commandUnconfirmed = false;
            StateObserved?.Invoke(State);
            return true;
        }
        catch (Exception ex) when (IsUnavailable(ex)) { if (!disposed) { Unavailable(); StateObserved?.Invoke(State); } return false; }
    }
    async Task ExecuteAsync(bool connect)
    {
        if (connect ? !CanConnect() : !CanDisconnect()) return;
        var selected = selectedProfile!;
        var session = snapshot?.SessionId;
        busy = true; messageCode = null; commandUnconfirmed = false; statusUnconfirmed = false; NotifyAll();
        try
        {
            var reply = await service.SendAsync(connect ? "connect" : "disconnect", selected.Id, Guid.NewGuid(), connect ? null : session);
            if (disposed) return;
            if (reply.Result != "accepted") messageCode = reply.ErrorCode ?? reply.Result;
            // La réponse à la commande ne fait jamais foi d'un état final ; seul status le publie.
            var refreshed = await RefreshCoreAsync();
            if (!disposed && !refreshed && reply.Result == "accepted") statusUnconfirmed = true;
        }
        catch (Exception ex) when (IsUnavailable(ex)) { if (!disposed) { Unavailable(); commandUnconfirmed = true; StateObserved?.Invoke(State); } }
        finally { busy = false; if (!disposed) NotifyAll(); }
    }
    public void Dispose() { disposed = true; Unavailable(); NotifyAll(); }
}
