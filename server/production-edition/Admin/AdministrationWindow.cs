using System.Globalization;
using System.Net.Http;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;

namespace Kermaria.Server.Admin;

internal sealed class AdministrationWindow : Window
{
    private readonly bool english;
    private readonly CancellationTokenSource remaining = new();
    private readonly TextBox endpoint = new();
    private readonly TextBox administrator = new();
    private readonly PasswordBox credential = new() { MaxLength = 256 };
    private readonly ComboBox authentication = new();
    private readonly Button connect = new();
    private readonly Button signOut = new();
    private readonly Button refresh = new();
    private readonly ComboBox operations = new() { DisplayMemberPath = nameof(OperationChoice.Label) };
    private readonly TextBox reason = new() { MaxLength = 1024 };
    private readonly Button loadReview = new();
    private readonly Button apply = new();
    private readonly TextBlock identity = new();
    private readonly TextBlock observation = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock feedback = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock reviewDetails = new() { TextWrapping = TextWrapping.Wrap, FontFamily = new FontFamily("Consolas") };
    private readonly WrapPanel facts = new();
    private readonly ComboBox view = new();
    private readonly StackPanel viewSelector = new();
    private readonly StackPanel configurationPanel = new();
    private readonly TextBlock coordinationText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly StackPanel vipPanel = new();
    private readonly StackPanel maintenancePanel = new();
    private readonly StackPanel preferencePanel = new();
    private readonly StackPanel ingressRuntimePanel = new();
    private readonly ComboBoxItem ingressRuntimeView = new();
    private readonly TextBlock ingressRuntimeText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock ingressRuntimePreferenceText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock ingressRuntimeComparisonText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button ingressRuntimeRefresh = new();
    private readonly ComboBoxItem preferenceView = new();
    private readonly TextBlock preferenceStatusText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock preferenceReviewText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock preferenceFeedback = new() { TextWrapping = TextWrapping.Wrap };
    private readonly ComboBox preferenceTarget = new();
    private readonly TextBox preferenceReason = new() { MaxLength = 1024 };
    private readonly Button preferenceRefresh = new();
    private readonly Button preferenceReviewButton = new();
    private readonly Button preferenceApply = new();
    private IngressPreference? preferenceStatus;
    private (IngressPreference Status, string Target, string Reason)? preferenceReview;
    private readonly ComboBoxItem configurationView = new();
    private readonly ComboBoxItem vipView = new();
    private readonly ComboBoxItem maintenanceView = new();
    private readonly TextBlock maintenanceStatusText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock maintenanceReviewText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock maintenanceFeedback = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBox maintenanceReason = new() { MaxLength = 1024 };
    private readonly Button maintenanceRefresh = new();
    private readonly Button maintenanceReviewButton = new();
    private readonly Button maintenanceApply = new();
    private EngineAdmissionMaintenanceStatus? maintenanceStatus;
    private (EngineAdmissionMaintenanceStatus Status, string Reason)? maintenanceReview;
    private readonly TextBlock vipObservation = new() { TextWrapping = TextWrapping.Wrap };
    private readonly WrapPanel vipFacts = new();
    private readonly Button vipRefresh = new();
    private readonly ComboBox vipOperations = new() { DisplayMemberPath = nameof(VipChoice.Label) };
    private readonly TextBox vipReason = new() { MaxLength = 1024 };
    private readonly Button vipReviewButton = new();
    private readonly TextBlock vipReviewDetails = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button vipApply = new();
    private readonly TextBlock vipFeedback = new() { TextWrapping = TextWrapping.Wrap };
    private IngressVipStatus? vipStatus;
    private (IngressVipStatus Status, IngressVipOperation Operation, string Reason)? vipReview;
    private ConfigurationHaClient? connection;
    private AdministratorSession? session;
    private ConfigurationHaStatus? status;
    private HaMigrationReview? review;
    private bool working;

    private sealed record OperationChoice(ConfigurationHaOperation Operation, string Label);
    private sealed record VipChoice(IngressVipOperation Operation, string Label);

    internal AdministrationWindow(bool english, string? initialEndpoint)
    {
        this.english = english;
        Title = T("Kermaria VPN — Administration serveur", "Kermaria VPN — Server administration");
        Width = 1000;
        Height = 770;
        MinWidth = 600;
        MinHeight = 500;
        FontFamily = new FontFamily("Segoe UI");
        FontSize = 14;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = new SolidColorBrush(Color.FromRgb(242, 247, 252));

        endpoint.Text = initialEndpoint ?? "";
        authentication.ItemsSource = new[] { T("Mot de passe", "Password"), T("Jeton administrateur historique", "Legacy administrator token") };
        authentication.SelectedIndex = 0;
        SetButton(connect, T("Se connecter", "Sign in"), primary: true);
        SetButton(signOut, T("Se déconnecter", "Sign out"));
        SetButton(refresh, T("Actualiser l’état", "Refresh status"));
        SetButton(loadReview, T("Lire la revue de migration", "Load migration review"));
        SetButton(apply, T("Exécuter", "Run"), primary: true);

        var canvas = new StackPanel { Margin = new Thickness(24) };
        Content = new ScrollViewer { Content = canvas, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        canvas.Children.Add(new TextBlock
        {
            Text = T("Administration serveur", "Server administration"),
            FontSize = 27,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 16)
        });

        var login = Card(canvas, T("Connexion au serveur", "Server connection"));
        login.Children.Add(new TextBlock
        {
            Text = T("Saisissez l’adresse de gestion HTTPS, ou l’adresse HTTP 127.0.0.1 de ce poste.",
                "Enter the HTTPS management address, or this computer’s 127.0.0.1 HTTP address."),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10)
        });
        var loginFields = new UniformGrid { Columns = 2 };
        login.Children.Add(loginFields);
        Field(loginFields, T("Adresse de gestion", "Management address"), endpoint);
        Field(loginFields, T("Authentification", "Authentication"), authentication);
        Field(loginFields, T("Nom d’administrateur", "Administrator name"), administrator);
        Field(loginFields, T("Mot de passe ou jeton", "Password or token"), credential);
        var loginButtons = new WrapPanel();
        loginButtons.Children.Add(connect);
        loginButtons.Children.Add(signOut);
        login.Children.Add(loginButtons);
        identity.Margin = new Thickness(0, 8, 0, 0);
        login.Children.Add(identity);

        canvas.Children.Add(viewSelector);
        Field(viewSelector, T("Vue d’administration", "Administration view"), view);
        configurationView.Content = T("Configuration", "Configuration");
        vipView.Content = T("VIP d’entrée", "Ingress VIP");
        maintenanceView.Content = T("Maintenance des admissions", "Admission maintenance");
        preferenceView.Content = T("Préférence du frontal", "Frontend preference");
        ingressRuntimeView.Content = T("État du frontal", "Frontend status");
        view.Items.Add(configurationView); view.Items.Add(vipView); view.Items.Add(maintenanceView); view.Items.Add(preferenceView); view.Items.Add(ingressRuntimeView);
        view.SelectedIndex = 0;
        canvas.Children.Add(configurationPanel);
        canvas.Children.Add(vipPanel);
        canvas.Children.Add(maintenancePanel);
        canvas.Children.Add(preferencePanel);
        canvas.Children.Add(ingressRuntimePanel);
        var ingressRuntimeCard = Card(ingressRuntimePanel, T("État du frontal", "Frontend status"));
        ingressRuntimeCard.Children.Add(new TextBlock
        {
            Text = T("Observation en lecture seule. La disponibilité de sélection ne prouve pas la capacité complète du service VPN. Les relais TCP actifs ne sont pas des sessions VPN.",
                "Read-only observation. Selection readiness does not establish full VPN service capacity. Active TCP relays are not VPN sessions."),
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12)
        });
        SetButton(ingressRuntimeRefresh, T("Actualiser les observations", "Refresh observations"));
        ingressRuntimeCard.Children.Add(ingressRuntimeRefresh);
        ingressRuntimeCard.Children.Add(ingressRuntimeText);
        ingressRuntimeCard.Children.Add(ingressRuntimePreferenceText);
        ingressRuntimeCard.Children.Add(ingressRuntimeComparisonText);
        ResetIngressRuntime();
        var preferenceCard = Card(preferencePanel, T("Préférence du frontal", "Frontend preference"));
        preferenceStatusText.Text = T("Actualisez pour lire la préférence enregistrée.", "Refresh to read the saved preference.");
        preferenceCard.Children.Add(preferenceStatusText);
        SetButton(preferenceRefresh, T("Actualiser la préférence", "Refresh preference"));
        preferenceCard.Children.Add(preferenceRefresh);
        Field(preferenceCard, T("Choisir le moteur préféré", "Choose a preferred backend"), preferenceTarget);
        Field(preferenceCard, T("Motif du changement", "Change reason"), preferenceReason);
        SetButton(preferenceReviewButton, T("Préparer la revue", "Prepare review"));
        preferenceCard.Children.Add(preferenceReviewButton);
        preferenceCard.Children.Add(preferenceReviewText);
        SetButton(preferenceApply, T("Confirmer la préférence", "Confirm preference"), primary: true);
        preferenceCard.Children.Add(preferenceApply);
        preferenceCard.Children.Add(preferenceFeedback);
        var maintenanceCard = Card(maintenancePanel, T("Maintenance des admissions moteur", "Engine admission maintenance"));
        maintenanceStatusText.Text = T("Actualisez pour lire les admissions.", "Refresh to read admission status.");
        maintenanceCard.Children.Add(maintenanceStatusText);
        SetButton(maintenanceRefresh, T("Actualiser les admissions", "Refresh admission status"));
        maintenanceCard.Children.Add(maintenanceRefresh);
        Field(maintenanceCard, T("Motif du changement", "Change reason"), maintenanceReason);
        SetButton(maintenanceReviewButton, T("Préparer la revue", "Prepare review"));
        maintenanceCard.Children.Add(maintenanceReviewButton);
        maintenanceCard.Children.Add(maintenanceReviewText);
        SetButton(maintenanceApply, T("Confirmer le changement", "Confirm change"), primary: true);
        maintenanceCard.Children.Add(maintenanceApply);
        maintenanceCard.Children.Add(maintenanceFeedback);
        var authority = Card(configurationPanel, T("Autorité de configuration", "Configuration authority"));
        observation.Margin = new Thickness(0, 0, 0, 10);
        authority.Children.Add(observation);
        authority.Children.Add(facts);
        authority.Children.Add(refresh);

        var coordinationCard = Card(configurationPanel, T("Coordination HA · lecture seule", "HA coordination · read only"));
        coordinationCard.Children.Add(coordinationText);
        coordinationText.Text = T("Connectez-vous pour lire la coordination.", "Sign in to read coordination.");

        var actions = Card(configurationPanel, T("Opérations", "Operations"));
        Field(actions, T("Opération", "Operation"), operations);
        actions.Children.Add(loadReview);
        reviewDetails.Margin = new Thickness(0, 8, 0, 8);
        actions.Children.Add(reviewDetails);
        Field(actions, T("Motif du changement", "Change reason"), reason);
        actions.Children.Add(apply);
        feedback.Margin = new Thickness(0, 12, 0, 0);
        actions.Children.Add(feedback);

        var vipAuthority = Card(vipPanel, T("VIP d’entrée", "Ingress VIP"));
        vipAuthority.Children.Add(vipObservation);
        vipAuthority.Children.Add(vipFacts);
        SetButton(vipRefresh, T("Actualiser l’état VIP", "Refresh VIP status"));
        vipAuthority.Children.Add(vipRefresh);
        var vipActions = Card(vipPanel, T("Opérations VIP", "VIP operations"));
        Field(vipActions, T("Opération VIP", "VIP operation"), vipOperations);
        Field(vipActions, T("Motif du changement VIP", "VIP change reason"), vipReason);
        SetButton(vipReviewButton, T("Préparer la revue", "Prepare review"));
        vipActions.Children.Add(vipReviewButton);
        vipReviewDetails.Margin = new Thickness(0, 8, 0, 8);
        vipActions.Children.Add(vipReviewDetails);
        SetButton(vipApply, T("Confirmer l’opération VIP", "Confirm VIP operation"), primary: true);
        vipActions.Children.Add(vipApply);
        vipActions.Children.Add(vipFeedback);
        vipObservation.Text = T("Actualisez pour lire l’état VIP.", "Refresh to read VIP status.");

        connect.Click += async (_, _) => await RunAsync(ConnectAsync);
        signOut.Click += async (_, _) => await RunAsync(SignOutAsync);
        refresh.Click += async (_, _) => await RunAsync(ReadStatusAsync);
        loadReview.Click += async (_, _) => await RunAsync(ReadReviewAsync);
        apply.Click += async (_, _) => await RunAsync(ExecuteAsync);
        authentication.SelectionChanged += (_, _) => UpdateControls();
        view.SelectionChanged += (_, _) => UpdateControls();
        vipRefresh.Click += async (_, _) => await RunVipAsync(ReadVipStatusAsync);
        vipReviewButton.Click += (_, _) => PrepareVipReview();
        vipApply.Click += async (_, _) => await RunVipAsync(ExecuteVipAsync);
        vipOperations.SelectionChanged += (_, _) => { vipReview = null; vipReviewDetails.Text = ""; UpdateControls(); };
        vipReason.TextChanged += (_, _) => { vipReview = null; vipReviewDetails.Text = ""; UpdateControls(); };
        ingressRuntimeRefresh.Click += async (_, _) => await ReadIngressRuntimeAsync();
        preferenceRefresh.Click += async (_, _) => await RunPreferenceAsync(ReadPreferenceAsync);
        preferenceReviewButton.Click += (_, _) => PreparePreferenceReview();
        preferenceApply.Click += async (_, _) => await RunPreferenceAsync(SavePreferenceAsync);
        preferenceTarget.SelectionChanged += (_, _) => { preferenceReview = null; preferenceReviewText.Text = ""; UpdateControls(); };
        preferenceReason.TextChanged += (_, _) => { preferenceReview = null; preferenceReviewText.Text = ""; UpdateControls(); };
        maintenanceRefresh.Click += async (_, _) => await RunMaintenanceAsync(ReadMaintenanceAsync);
        maintenanceReviewButton.Click += (_, _) => PrepareMaintenanceReview();
        maintenanceApply.Click += async (_, _) => await RunMaintenanceAsync(ExecuteMaintenanceAsync);
        maintenanceReason.TextChanged += (_, _) => { maintenanceReview = null; maintenanceReviewText.Text = ""; UpdateControls(); };
        operations.SelectionChanged += (_, _) =>
        {
            reason.Clear();
            review = null;
            reviewDetails.Text = "";
            UpdateControls();
        };
        reason.TextChanged += (_, _) => UpdateControls();
        Closed += (_, _) =>
        {
            remaining.Cancel();
            connection?.Dispose();
            remaining.Dispose();
        };
        SetStatus(null, T("Connectez-vous pour lire l’état du serveur.", "Sign in to read the server status."));
    }

    private string T(string french, string other) => english ? other : french;
    private OperationChoice? Selected => operations.SelectedItem as OperationChoice;

    private static StackPanel Card(Panel root, string title)
    {
        var content = new StackPanel();
        content.Children.Add(new TextBlock { Text = title, FontSize = 18, FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 12) });
        root.Children.Add(new Border
        {
            Background = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(212, 224, 237)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(18),
            Margin = new Thickness(0, 0, 0, 14),
            Child = content
        });
        return content;
    }

    private static void Field(Panel panel, string label, Control input)
    {
        var field = new StackPanel { Margin = new Thickness(0, 0, 12, 10) };
        field.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0, 0, 0, 4) });
        input.Padding = new Thickness(8, 6, 8, 6);
        AutomationProperties.SetName(input, label);
        field.Children.Add(input);
        panel.Children.Add(field);
    }

    private static void SetButton(Button button, string label, bool primary = false)
    {
        button.Content = label;
        button.HorizontalAlignment = HorizontalAlignment.Left;
        button.MinHeight = 34;
        button.Padding = new Thickness(12, 6, 12, 6);
        button.Margin = new Thickness(0, 0, 8, 4);
        if (primary)
        {
            button.Background = new SolidColorBrush(Color.FromRgb(8, 102, 191));
            button.Foreground = Brushes.White;
        }
    }

    private async Task RunAsync(Func<Task> action)
    {
        if (working) return;
        working = true;
        feedback.Text = "";
        UpdateControls();
        try { await action(); }
        catch (OperationCanceledException) when (remaining.IsCancellationRequested) { }
        catch (Exception error) { feedback.Text = Failure(error); }
        finally
        {
            working = false;
            if (!remaining.IsCancellationRequested) UpdateControls();
        }
    }

    private async Task ConnectAsync()
    {
        if (connection is not null) return;
        Uri address;
        try { address = ConfigurationHaClient.ParseEndpoint(endpoint.Text.Trim()); }
        catch (Exception error) when (error is ArgumentException or FormatException)
        {
            feedback.Text = T("Adresse invalide. Saisissez une adresse HTTPS de gestion ou une adresse locale HTTP avec un port.",
                "Invalid address. Enter an HTTPS management address or a local HTTP address with a port.");
            return;
        }
        string secret = credential.Password;
        string name = administrator.Text.Trim();
        bool useToken = authentication.SelectedIndex == 1;
        if (secret.Length == 0 || (!useToken && name.Length == 0))
        {
            feedback.Text = T("Renseignez les informations de connexion.", "Enter the sign-in details.");
            return;
        }
        credential.Clear();
        var candidate = new ConfigurationHaClient(address);
        try
        {
            session = useToken
                ? await candidate.SignInWithTokenAsync(secret, remaining.Token)
                : await candidate.SignInAsync(name, secret, remaining.Token);
        }
        catch { candidate.Dispose(); throw; }
        if (remaining.IsCancellationRequested) { candidate.Dispose(); return; }
        connection = candidate;
        identity.Text = T($"Session administrateur · {session.AdministratorId}", $"Administrator session · {session.AdministratorId}");
        if (session.HaAdministrationMode != "configuration-history")
        {
            SetStatus(null, T("Le serveur ne publie pas d’autorité de configuration pour cette session.",
                "The server does not expose configuration authority for this session."));
            return;
        }
        await ReadStatusAsync();
    }

    private async Task SignOutAsync()
    {
        var current = connection;
        if (current is null) return;
        status = null;
        coordinationText.Text = T("Déconnexion…", "Signing out…");
        try { await current.SignOutAsync(remaining.Token); }
        finally
        {
            current.Dispose();
            connection = null;
            session = null;
            SetMaintenanceStatus(null, T("Actualisez pour lire les admissions.", "Refresh to read admission status."));
            maintenanceFeedback.Text = "";
            SetPreferenceStatus(null, T("Actualisez pour lire la préférence enregistrée.", "Refresh to read the saved preference."));
            preferenceFeedback.Text = "";
            ResetIngressRuntime();
            SetVipStatus(null, T("Actualisez pour lire l’état VIP.", "Refresh to read VIP status."));
            vipFeedback.Text = "";
            identity.Text = "";
            coordinationText.Text = T("Connectez-vous pour lire la coordination.", "Sign in to read coordination.");
            credential.Clear();
            SetStatus(null, T("Connectez-vous pour lire l’état du serveur.", "Sign in to read the server status."));
        }
    }

    private async Task ReadStatusAsync()
    {
        var current = connection;
        if (current is null || remaining.IsCancellationRequested || session?.HaAdministrationMode != "configuration-history") return;
        SetStatus(null, T("Actualisation…", "Refreshing…"));
        coordinationText.Text = T("Actualisation…", "Refreshing…");
        CoordinationStatus? receivedCoordination = null;
        bool coordinationRead = false;
        async Task ReadAuthority()
        {
            try { SetStatus(await current.ReadStatusAsync(remaining.Token), ""); }
            catch (Exception error) when (!remaining.IsCancellationRequested) { SetStatus(null, Failure(error)); }
        }
        async Task ReadCoordination()
        {
            try
            {
                receivedCoordination = await current.ReadCoordinationAsync(remaining.Token);
                coordinationRead = true;
            }
            catch (Exception error) when (!remaining.IsCancellationRequested)
            { coordinationText.Text = error.Message is "http_401" or "http_403" ? Failure(error) : T("Coordination invérifiable ou indisponible.", "Coordination unverified or unavailable."); }
        }
        await Task.WhenAll(ReadAuthority(), ReadCoordination());
        if (coordinationRead && !remaining.IsCancellationRequested)
        {
            switch (ConfigurationHaClient.CoordinationConflict(receivedCoordination, status))
            {
                case "scope_mismatch":
                    coordinationText.Text = T("Les états concernent des périmètres différents. Actualisez l’état.",
                        "The snapshots refer to different scopes. Refresh the status.");
                    break;
                case "observation_mismatch":
                    coordinationText.Text = T("L’autorité de configuration a changé entre les lectures. Actualisez l’état.",
                        "Configuration authority changed between reads. Refresh the status.");
                    break;
                default:
                    ShowCoordination(receivedCoordination);
                    break;
            }
        }
    }

    private void ShowCoordination(CoordinationStatus? value)
    {
        if (value is null) { coordinationText.Text = T("Fonction indisponible sur ce serveur ancien.", "Feature unavailable on this older server."); return; }
        if (!value.Enabled) { coordinationText.Text = T("Coordination manuelle (profil STRICT).", "Manual coordination (STRICT profile)."); return; }
        string Enabled(bool enabled) => enabled ? T("activée", "enabled") : T("désactivée", "disabled");
        string Permit(bool? permit) => permit switch { true => T("actif", "active"), false => T("absent", "absent"), null => T("invérifiable", "unverified") };
        string Role(CoordinationRole role) => $"{T("permis local", "local permit")} {Permit(role.LocalPermit)} · {CoordinationReason(role.Reason)}";
        var p = value.Peer!;
        string time = p.ObservedAt?.ToLocalTime().ToString("g", Culture()) ?? "—";
        string attempt = value.Attempt is { } a ? $"{(a.Role == 1 ? "Configuration" : "VIP")} · {CoordinationOutcome(a.Outcome)} · {a.At.ToLocalTime().ToString("g", Culture())} · {T("époque", "epoch")} {a.Epoch} · {a.OperationId}" : T("aucune", "none");
        string audit = value.Audit switch
        {
            "recorded" => T("enregistré", "recorded"),
            "waiting" => T("en attente", "waiting"),
            _ => T("indisponible", "unavailable")
        };
        string listener = status is null
            ? $"{T("Écoute locale du canal de preuve", "Local evidence listener")} · {(value.Listener ? T("active", "running") : T("arrêtée", "stopped"))}\n"
            : "";
        string scope = status?.State is null
            ? $"{T("Périmètre de coordination", "Coordination scope")} · {value.ClusterId} · {T("génération", "generation")} {value.Generation} · {value.LocalNode} / {value.PeerNode}\n"
            : "";
        string supervision = value.Supervision is { } s
            ? $"{T("Supervision Zabbix (avis uniquement)", "Zabbix monitoring (advisory only)")} · {SupervisionStatus(s.Status)}" +
              (s.AgeMs is { } supervisionAge ? $" · {s.ObservedAt!.Value.ToLocalTime().ToString("g", Culture())} · {T("âge à la lecture", "age at sampling")} {supervisionAge.ToString(Culture())} ms" : $" · {T("fraîcheur inconnue", "freshness unknown")}") +
              $"\n{T("Évaluation indicative", "Advisory assessment")} · {SupervisionAssessment(s.Assessment)}\n"
            : "";
        coordinationText.Text = $"{T("Profil", "Profile")} · {value.Profile} · {T("nœud préféré", "preferred node")} {value.PreferredNode ?? "—"} · {T("reprise automatique", "automatic resume")} {Enabled(value.AutoResume)}" +
            (value.Tradeoff ? $" · {T("compromis de disponibilité accepté", "availability tradeoff accepted")}" : "") + "\n" +
            scope + listener + $"{T("Signal authentifié du pair", "Authenticated peer heartbeat")} · {CoordinationPeerStatus(p.Status)}" +
            (p.AgeMs is { } age ? $" · {time} · {T("âge à la lecture", "age at sampling")} {age.ToString(Culture())} ms" : "") + "\n" +
            supervision +
            $"Configuration · {Role(value.Configuration!)}\n{T("VIP d’entrée", "Ingress VIP")} · {Role(value.IngressVip!)}\n" +
            $"{T("Audit", "Audit")} · {audit}\n{T("Dernière tentative automatique", "Latest automatic attempt")} · {attempt}";
    }

    private string SupervisionStatus(string value) => value switch
    {
        "waiting" => T("En attente", "Waiting"),
        "ok" => T("Déclencheur normal", "Trigger OK"),
        "problem" => T("Problème", "Problem"),
        "stale" => T("Périmée", "Stale"),
        _ => T("Indisponible", "Unavailable")
    };

    private string SupervisionAssessment(string value) => value switch
    {
        "waiting" => T("En attente", "Waiting"),
        "monitoring-unavailable" => T("Supervision indisponible", "Monitoring unavailable"),
        "alert-with-fresh-heartbeat" => T("Alerte avec signal récent", "Alert with fresh heartbeat"),
        "alert-without-fresh-heartbeat" => T("Alerte sans signal récent", "Alert without fresh heartbeat"),
        "trigger-ok-with-fresh-heartbeat" => T("Déclencheur normal avec signal récent", "Trigger OK with fresh heartbeat"),
        _ => T("Déclencheur normal sans signal récent", "Trigger OK without fresh heartbeat")
    };

    private string CoordinationPeerStatus(string status) => status switch
    {
        "waiting" => T("En attente", "Waiting"),
        "stale" => T("Périmé", "Stale"),
        "indeterminate" => T("Indéterminé", "Indeterminate"),
        "suspected" => T("Perte suspectée", "Loss suspected"),
        "reachable" => T("Joignable", "Reachable"),
        _ => T("En rétablissement", "Recovering")
    };

    private string CoordinationReason(string reason) => reason switch
    {
        "role-not-configured" => T("Rôle non configuré", "Role not configured"),
        "local-role-unverifiable" => T("Rôle local invérifiable", "Local role unverifiable"),
        "local-proof-listener-unavailable" => T("Écoute locale indisponible", "Local listener unavailable"),
        "uninitialized" => T("Journal non initialisé", "Journal not initialized"),
        "pending-fencing" => T("Isolation du titulaire en cours", "Holder fencing pending"),
        "follower" => T("Nœud suiveur", "Follower node"),
        "preferred-peer-in-ambiguity" => T("Abstention en faveur du pair préféré", "Waiting for the preferred peer"),
        "peer-proof-refused-or-elapsed" => T("Preuve du pair refusée ou périmée", "Peer evidence refused or stale"),
        "role-not-held" => T("Rôle non détenu", "Role not held"),
        "live-local-permit" => T("Permis local maintenu", "Local permit retained"),
        "automatic-resume-disabled" => T("Reprise automatique désactivée", "Automatic resume disabled"),
        "first-authenticated-heartbeat-exclusion-proof-still-required" => T("Premier signal reçu, preuve d’exclusion requise", "First heartbeat received, exclusion proof required"),
        _ => T("Pair joignable, preuve d’exclusion requise", "Peer reachable, exclusion proof required")
    };

    private string CoordinationOutcome(string value)
    {
        const string suffix = "-audit-unavailable";
        bool auditUnavailable = value.EndsWith(suffix, StringComparison.Ordinal);
        if (auditUnavailable) value = value[..^suffix.Length];
        string text = value switch
        {
            "reauthorized" => T("Réautorisé", "Reauthorized"),
            "refused" => T("Refusé", "Refused"),
            "cancelled" => T("Annulé", "Cancelled"),
            "deferred-stale-observation" => T("Différé, observation périmée", "Deferred, stale observation"),
            _ => T("Audit indisponible", "Audit unavailable")
        };
        return auditUnavailable ? text + " · " + T("audit indisponible", "audit unavailable") : text;
    }

    private async Task ReadReviewAsync()
    {
        var current = connection;
        var observed = status;
        if (current is null || observed is null || Selected?.Operation != ConfigurationHaOperation.MigrateAccounts) return;
        review = null;
        reviewDetails.Text = "";
        var candidate = await current.ReadMigrationReviewAsync(remaining.Token);
        if (!ConfigurationHaClient.MatchesMigrationReview(observed, candidate))
        {
            await ReadStatusAsync();
            feedback.Text = T("Le périmètre de la revue a changé. Relisez l’état et la revue.",
                "The review scope changed. Refresh the status and load the review again.");
            return;
        }
        review = candidate;
        var plan = candidate.Plan;
        reviewDetails.Text = T($"Historique {plan.ConfigurationRevision} · {plan.ConfigurationSha256}\nComptes {plan.AccountRevision} · {plan.AccountSha256}",
            $"History {plan.ConfigurationRevision} · {plan.ConfigurationSha256}\nAccounts {plan.AccountRevision} · {plan.AccountSha256}") + "\n" +
            T("Les accès locaux reprennent après le rattrapage du pair et la réacquisition du permis.",
                "Local access resumes after the peer catches up and the permit is reacquired.");
    }

    private async Task ExecuteAsync()
    {
        var current = connection;
        var observed = status;
        var choice = Selected;
        if (current is null || observed is null || choice is null) return;
        try
        {
            var result = await current.ExecuteAsync(choice.Operation, observed, reason.Text.Trim(), review, remaining.Token);
            feedback.Text = DescribeResult(result) + " " + result.OperationId;
        }
        finally { await ReadStatusAsync(); }
    }

    private void ResetIngressRuntime()
    {
        ingressRuntimeText.Text = T("Actualisez pour lire l’état du frontal.", "Refresh to read frontend status.");
        ingressRuntimePreferenceText.Text = "";
        ingressRuntimeComparisonText.Text = "";
    }

    private async Task ReadIngressRuntimeAsync()
    {
        if (working || connection is not { } current || session?.IngressRuntimeObservationEnabled != true ||
            session.HaAdministrationMode is not ("configuration-history" or "windows-engine")) return;
        working = true;
        ResetIngressRuntime();
        ingressRuntimeText.Text = T("Lecture de l’état du frontal…", "Reading frontend status…");
        UpdateControls();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(remaining.Token);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            // These reads are independent of the editable preference review and of each other.
            var runtimeTask = current.ReadIngressRuntimeAsync(deadline.Token);
            var preferenceTask = session.IngressPreferenceAdministrationEnabled ? current.ReadIngressPreferenceForComparisonAsync(deadline.Token) : null;
            try
            {
                var runtime = await runtimeTask;
                string capture = runtime.ObservedAtUtc.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
                ingressRuntimeText.Text = T($"Capture {capture} · configuration {runtime.ConfigSha256}\nÉcoute TCP {(runtime.ListenerBound ? "ouverte" : "fermée")} · conditions de sélection {(runtime.SelectionReady ? "réunies" : "non réunies")}\nPréférence observée : {runtime.PreferredBackendId ?? "aucune"} · révision {runtime.PreferenceRevision?.ToString(Culture()) ?? "indisponible"}",
                    $"Captured {capture} · configuration {runtime.ConfigSha256}\nTCP listener {(runtime.ListenerBound ? "open" : "closed")} · selection conditions {(runtime.SelectionReady ? "met" : "unmet")}\nObserved preference: {runtime.PreferredBackendId ?? "none"} · revision {runtime.PreferenceRevision?.ToString(Culture()) ?? "unavailable"}");
                foreach (var backend in runtime.Backends)
                    ingressRuntimeText.Text += T($"\n{backend.BackendId} · éligible : {(backend.Ready ? "oui" : "non")} · relais TCP actifs : {backend.ActiveRelays} · âge de l’observation : {(backend.ObservationAgeMs is { } age ? age.ToString(Culture()) + " ms" : "indisponible")}",
                        $"\n{backend.BackendId} · ready: {(backend.Ready ? "yes" : "no")} · active TCP relays: {backend.ActiveRelays} · observation age: {(backend.ObservationAgeMs is { } ageEn ? ageEn.ToString(Culture()) + " ms" : "unavailable")}");
            }
            catch (OperationCanceledException) when (remaining.IsCancellationRequested) { throw; }
            catch (Exception error) { ingressRuntimeText.Text = T("Frontal : lecture indisponible. ", "Frontend: read unavailable. ") + Failure(error); }
            if (preferenceTask is not null) try
            {
                var preference = await preferenceTask;
                ingressRuntimePreferenceText.Text = T($"\nPréférence enregistrée : {preference.PreferredBackendId ?? "aucune"} · révision {preference.Revision}",
                    $"\nSaved preference: {preference.PreferredBackendId ?? "none"} · revision {preference.Revision}");
            }
            catch (OperationCanceledException) when (remaining.IsCancellationRequested) { throw; }
            catch (Exception error) { ingressRuntimePreferenceText.Text = T("\nPréférence enregistrée : lecture indisponible. ", "\nSaved preference: read unavailable. ") + Failure(error); }
            if (runtimeTask.IsCompletedSuccessfully && preferenceTask?.IsCompletedSuccessfully == true)
            {
                bool? comparison = ConfigurationHaClient.CompareIngressRuntimePreference(runtimeTask.Result, preferenceTask.Result);
                ingressRuntimeComparisonText.Text = comparison switch
                {
                    true => T("\nComparaison : préférence et révision concordent.", "\nComparison: preference and revision match."),
                    false => T("\nLa préférence ou la révision diffère entre les deux relevés.", "\nThe preference or revision differs between the two readings."),
                    null => T("\nComparaison : impossible pour ces observations.", "\nComparison: these observations cannot be compared.")
                };
            }
        }
        catch (OperationCanceledException) when (remaining.IsCancellationRequested) { }
        finally
        {
            working = false;
            if (!remaining.IsCancellationRequested) UpdateControls();
        }
    }

    private void SetPreferenceStatus(IngressPreference? value, string message)
    {
        preferenceStatus = value; preferenceReview = null; preferenceReviewText.Text = "";
        preferenceTarget.ItemsSource = value?.AllowedBackendIds;
        preferenceTarget.SelectedIndex = -1;
        preferenceStatusText.Text = value == null ? message :
            T($"Moteur préféré enregistré : {value.PreferredBackendId ?? "aucun"} · révision {value.Revision}\nLe routage effectif dépend de l’éligibilité des moteurs.",
              $"Saved preferred backend: {value.PreferredBackendId ?? "none"} · revision {value.Revision}\nActual routing depends on backend eligibility.");
        UpdateControls();
    }

    private async Task RunPreferenceAsync(Func<Task> action)
    {
        if (working) return;
        working = true; preferenceFeedback.Text = ""; UpdateControls();
        try { await action(); }
        catch (OperationCanceledException) when (remaining.IsCancellationRequested) { }
        catch (Exception error)
        {
            string message = error.Message switch
            {
                "dynamic_preference_not_configured" => T("La préférence dynamique n’est pas configurée.", "Dynamic preference is not configured."),
                "ingress_ownership_missing" => T("La console doit d’abord enregistrer le frontal TCP.", "The console must register the TCP frontend first."),
                "stale_scope" or "revision_conflict" or "operation_key_conflict" or "operation_in_progress" =>
                    T("La préférence a changé ou une autre opération est en cours. Actualisez-la.", "The preference has changed or another operation is in progress. Refresh it."),
                _ => Failure(error)
            };
            SetPreferenceStatus(null, "");
            preferenceFeedback.Text = message;
        }
        finally { working = false; if (!remaining.IsCancellationRequested) UpdateControls(); }
    }

    private async Task ReadPreferenceAsync()
    {
        if (connection == null) return;
        SetPreferenceStatus(null, T("Lecture en cours…", "Reading…"));
        SetPreferenceStatus(await connection.ReadIngressPreferenceAsync(remaining.Token), "");
    }

    private void PreparePreferenceReview()
    {
        if (preferenceStatus is not { } observed || preferenceTarget.SelectedItem is not string target || string.IsNullOrWhiteSpace(preferenceReason.Text)) return;
        var auditReason = preferenceReason.Text.Trim();
        preferenceReview = (observed, target, auditReason);
        preferenceReviewText.Text = T($"Moteur choisi : {target} · révision {observed.Revision}\nMotif : {auditReason}",
            $"Selected backend: {target} · revision {observed.Revision}\nReason: {auditReason}");
        UpdateControls();
    }

    private async Task SavePreferenceAsync()
    {
        if (connection == null || preferenceReview is not { } reviewed || !ReferenceEquals(preferenceStatus, reviewed.Status)) return;
        SetPreferenceStatus(null, T("Relisez la préférence avant toute nouvelle action.", "Refresh the preference before another action."));
        var result = await connection.SaveIngressPreferenceAsync(reviewed.Status, reviewed.Target, reviewed.Reason, remaining.Token);
        preferenceFeedback.Text = T($"Préférence enregistrée à la révision {result.Revision}. Relisez-la avant toute nouvelle action.", $"Preference saved at revision {result.Revision}. Refresh it before another action.");
    }

    private async Task RunVipAsync(Func<Task> action)
    {
        if (working) return;
        working = true;
        vipFeedback.Text = "";
        UpdateControls();
        try { await action(); }
        catch (OperationCanceledException) when (remaining.IsCancellationRequested) { }
        catch (Exception error) { vipFeedback.Text = Failure(error); }
        finally { working = false; if (!remaining.IsCancellationRequested) UpdateControls(); }
    }

    private async Task RunMaintenanceAsync(Func<Task> action)
    {
        if (working) return;
        working = true; maintenanceFeedback.Text = ""; UpdateControls();
        try { await action(); }
        catch (OperationCanceledException) when (remaining.IsCancellationRequested) { }
        catch (Exception error)
        {
            SetMaintenanceStatus(null, T("État des admissions indisponible.", "Admission status unavailable."));
            maintenanceFeedback.Text = error is System.Net.Http.HttpRequestException { StatusCode: System.Net.HttpStatusCode.Conflict }
                ? T("L’état a changé ou une autre opération est en cours. Actualisez les admissions.", "The status has changed or another operation is in progress. Refresh admission status.")
                : T("Résultat indisponible ou invérifiable. Relisez les admissions avant toute nouvelle action.", "Result unavailable or unverifiable. Refresh admission status before another action.");
        }
        finally { working = false; if (!remaining.IsCancellationRequested) UpdateControls(); }
    }

    private void SetMaintenanceStatus(EngineAdmissionMaintenanceStatus? observed, string message)
    {
        maintenanceStatus = observed; maintenanceReview = null; maintenanceReviewText.Text = "";
        maintenanceStatusText.Text = observed is null ? message : MaintenanceDetails(observed);
        UpdateControls();
    }

    private string MaintenanceDetails(EngineAdmissionMaintenanceStatus s)
    {
        string mode = s.Admission == "open" ? T("Ouvertes", "Open") : T("En drainage", "Draining");
        return T($"Organisation : {s.Organization}\nRévision : {s.Revision}\nAdmissions : {mode}\nSessions actives observées : {s.ActiveSessions}\nSessions en attente observées : {s.PendingSessions}",
            $"Organization: {s.Organization}\nRevision: {s.Revision}\nAdmission: {mode}\nObserved active sessions: {s.ActiveSessions}\nObserved pending sessions: {s.PendingSessions}");
    }

    private async Task ReadMaintenanceAsync()
    {
        if (connection is null) return;
        SetMaintenanceStatus(null, T("Lecture en cours…", "Reading…"));
        var observed = await connection.ReadEngineAdmissionMaintenanceAsync(remaining.Token);
        SetMaintenanceStatus(observed, "");
    }

    private void PrepareMaintenanceReview()
    {
        if (maintenanceStatus is not { } observed || string.IsNullOrWhiteSpace(maintenanceReason.Text)) return;
        string auditReason = maintenanceReason.Text.Trim();
        maintenanceReview = (observed, auditReason);
        string target = observed.Admission == "open"
            ? T("Mettre en drainage", "Drain admissions")
            : T("Rouvrir les admissions", "Reopen admissions");
        maintenanceReviewText.Text = T($"{target} pour la révision {observed.Revision}.\nMotif : {auditReason}",
            $"{target} for revision {observed.Revision}.\nReason: {auditReason}");
        UpdateControls();
    }

    private async Task ExecuteMaintenanceAsync()
    {
        if (connection is null || maintenanceReview is not { } reviewed || maintenanceStatus != reviewed.Status) return;
        SetMaintenanceStatus(null, T("Relisez les admissions avant une nouvelle action.", "Refresh admission status before another action."));
        var result = await connection.ExecuteEngineAdmissionMaintenanceAsync(reviewed.Status, reviewed.Reason, remaining.Token);
        maintenanceFeedback.Text = T($"Changement confirmé à la révision {result.Revision}. Relisez les admissions avant une nouvelle action.", $"Change confirmed at revision {result.Revision}. Refresh admission status before another action.");
    }

    private async Task ReadVipStatusAsync()
    {
        if (connection is null || session?.HaAdministrationMode != "configuration-history" || !session.IngressVipAdministrationEnabled) return;
        try { SetVipStatus(await connection.ReadIngressVipStatusAsync(remaining.Token), ""); }
        catch (Exception error) when (!remaining.IsCancellationRequested) { SetVipStatus(null, Failure(error)); }
    }

    private void SetVipStatus(IngressVipStatus? observed, string explanation)
    {
        vipStatus = observed;
        vipReview = null;
        vipReviewDetails.Text = "";
        vipObservation.Text = explanation;
        vipFacts.Children.Clear();
        vipOperations.ItemsSource = observed is null ? Array.Empty<VipChoice>() :
            ConfigurationHaClient.AvailableIngressVipOperations(observed).Select(op => new VipChoice(op, VipLabel(op))).ToArray();
        vipOperations.SelectedIndex = -1;
        vipReason.Clear();
        if (observed is not null)
        {
            VipFact(T("Adresse de service", "Service address"), $"{observed.ServiceAddress}/{observed.PrefixLength}");
            VipFact(T("Présence native de l’alias", "Native alias presence"), observed.Presence switch
            {
                "present" => T("Présent", "Present"), "absent" => T("Absent", "Absent"),
                "conflict" => T("Conflit", "Conflict"), _ => T("Indéterminée", "Unknown")
            });
            VipFact(T("Autorisation publiée du frontal", "Published relay admission"), observed.RelayAdmissionPublished ? T("Publiée", "Published") : T("Absente", "Absent"));
            VipFact(T("Permis local", "Local permit"), observed.LocalPermit ? T("Actif", "Active") : T("Absent", "Absent"));
            VipFact(T("Écoute locale du canal de preuve", "Local evidence listener"), observed.PeerListenerRunning ? T("Active", "Running") : T("Arrêtée", "Stopped"));
            if (observed.State is { } state)
            {
                VipFact(T("Journal", "Journal"), Phase(state.Phase));
                VipFact(T("Cluster et génération", "Cluster and generation"), $"{state.ClusterId} · {state.Generation}");
                VipFact(T("Nœud local et pair", "Local node and peer"), $"{state.LocalNode} · {state.PeerNode}");
                VipFact(T("Titulaire et époque", "Holder and epoch"), $"{state.Holder} · {state.Epoch}");
                if (state.Phase == 3) VipFact(T("Identifiant de cession", "Release identifier"), state.Transfer?.ToString("D") ?? T("Indisponible", "Unavailable"));
            }
            else VipFact(T("Journal", "Journal"), T("À initialiser", "Awaiting initialization"));
        }
        UpdateControls();
    }

    private void VipFact(string label, string value)
    {
        var item = new StackPanel { Width = 220, Margin = new Thickness(0, 8, 12, 12) };
        item.Children.Add(new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap, Foreground = Brushes.DimGray });
        item.Children.Add(new TextBlock { Text = value, TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold });
        vipFacts.Children.Add(item);
    }

    private string VipLabel(IngressVipOperation operation) => operation switch
    {
        IngressVipOperation.Initialize => T("Initialiser le journal VIP", "Initialize VIP journal"),
        IngressVipOperation.Acquire => T("Acquérir la VIP", "Acquire VIP"),
        IngressVipOperation.Release => T("Céder la VIP au pair", "Release VIP to peer"),
        IngressVipOperation.FinishRelease => T("Terminer la cession VIP", "Finish VIP release"),
        _ => throw new ArgumentOutOfRangeException(nameof(operation))
    };

    private void PrepareVipReview()
    {
        if (vipStatus is not { } observed || vipOperations.SelectedItem is not VipChoice choice || string.IsNullOrWhiteSpace(vipReason.Text)) return;
        string auditReason = vipReason.Text.Trim();
        vipReview = (observed, choice.Operation, auditReason);
        string scope = observed.State is { } s ? $"{s.ClusterId} · {s.Generation} · {s.LocalNode} / {s.PeerNode} · {s.Epoch} · {s.Transfer}" : T("Journal absent", "Journal absent");
        vipReviewDetails.Text = $"{choice.Label}\n{observed.ServiceAddress}/{observed.PrefixLength} · {scope}\n{T("Motif", "Reason")} : {auditReason}";
        if (choice.Operation is IngressVipOperation.Release or IngressVipOperation.FinishRelease)
            vipReviewDetails.Text += "\n" + T("La cession ferme les sessions actives.", "Release closes active sessions.");
        UpdateControls();
    }

    private async Task ExecuteVipAsync()
    {
        if (connection is null || vipReview is not { } reviewed || vipStatus != reviewed.Status) return;
        try
        {
            var result = await connection.ExecuteIngressVipAsync(reviewed.Operation, reviewed.Status, reviewed.Reason, remaining.Token);
            vipFeedback.Text = T("Transition VIP confirmée par le serveur. ", "VIP transition confirmed by the server. ") + result.OperationId;
        }
        finally { await ReadVipStatusAsync(); }
    }

    private void SetStatus(ConfigurationHaStatus? observed, string explanation)
    {
        status = observed;
        observation.Text = explanation;
        facts.Children.Clear();
        operations.ItemsSource = observed is null ? Array.Empty<OperationChoice>() :
            ConfigurationHaClient.AvailableOperations(observed).Select(operation => new OperationChoice(operation, Label(operation))).ToArray();
        operations.SelectedIndex = -1;
        review = null;
        reviewDetails.Text = "";
        reason.Clear();

        if (observed is not null)
        {
            var role = observed.State;
            Fact(T("Journal", "Journal"), role is null ? T("À initialiser", "Awaiting initialization") : Phase(role.Phase));
            Fact(T("Écoute locale du canal de preuve", "Local evidence listener"),
                observed.PeerListenerRunning ? T("Active", "Running") : T("Arrêtée", "Stopped"));
            Fact(T("Permis d’écriture local", "Local write permit"), observed.LocalPermit ? T("Actif", "Active") : T("Absent", "Absent"));
            Fact(T("Révision locale", "Local revision"), observed.LocalRevision?.ToString(Culture()) ?? T("Indisponible", "Unavailable"));
            if (role is not null)
            {
                Fact(T("Cluster et génération", "Cluster and generation"), $"{role.ClusterId} · {role.Generation}");
                Fact(T("Nœud local et pair", "Local node and peer"), $"{role.LocalNode} · {role.PeerNode}");
                Fact(T("Titulaire et époque", "Holder and epoch"), $"{role.Holder} · {role.Epoch}");
                if (role.Phase == 3) Fact(T("Cession en cours", "Pending release"), role.Transfer.ToString());
            }
            Fact(T("Rattrapage périodique", "Periodic catch-up"), observed.ReplicationIntervalMs is int interval
                ? $"{interval.ToString("N0", Culture())} ms" : T("Désactivé", "Disabled"));
            Fact(T("Transfert des écritures", "Mutation forwarding"), observed.ForwardPeerMutations ? T("Activé", "Enabled") : T("Désactivé", "Disabled"));
            Fact(T("Réplication des comptes locaux", "Local account replication"), observed.ReplicateLocalHubAccounts ? T("Activée", "Enabled") : T("Désactivée", "Disabled"));
            if (observed.PeriodicReplication is { } periodic)
            {
                string label = periodic.Status switch
                {
                    "applied" => T("Révision appliquée", "Revision applied"),
                    "current" => T("Révision confirmée", "Revision confirmed"),
                    "skipped" => T("Différé", "Deferred"),
                    "not-applicable" => T("Hors périmètre", "Not applicable"),
                    _ => T("Vérification refusée", "Verification refused")
                };
                if (periodic.Revision is ulong revision) label += $" · {revision}";
                if (periodic.ConfirmedAt is DateTimeOffset confirmed) label += $" · {confirmed.ToLocalTime().ToString("g", Culture())}";
                Fact(T("Dernier cycle périodique", "Last periodic check"), label);
            }
        }
        UpdateControls();
    }

    private void Fact(string label, string value)
    {
        var item = new StackPanel { Width = 220, Margin = new Thickness(0, 0, 12, 12) };
        item.Children.Add(new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap, Foreground = Brushes.DimGray });
        item.Children.Add(new TextBlock { Text = value, TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold });
        facts.Children.Add(item);
    }

    private void UpdateControls()
    {
        bool signedIn = connection is not null;
        bool vipAllowed = signedIn && session?.HaAdministrationMode == "configuration-history" && session.IngressVipAdministrationEnabled;
        bool maintenanceAllowed = signedIn && session?.EngineAdmissionMaintenanceEnabled == true && session.HaAdministrationMode is "configuration-history" or "windows-engine";
        bool preferenceAllowed = signedIn && session?.IngressPreferenceAdministrationEnabled == true && session.HaAdministrationMode is "configuration-history" or "windows-engine";
        bool ingressRuntimeAllowed = signedIn && session?.IngressRuntimeObservationEnabled == true && session.HaAdministrationMode is "configuration-history" or "windows-engine";
        ingressRuntimeView.Visibility = ingressRuntimeAllowed ? Visibility.Visible : Visibility.Collapsed;
        preferenceView.Visibility = preferenceAllowed ? Visibility.Visible : Visibility.Collapsed;
        vipView.Visibility = vipAllowed ? Visibility.Visible : Visibility.Collapsed;
        maintenanceView.Visibility = maintenanceAllowed ? Visibility.Visible : Visibility.Collapsed;
        viewSelector.Visibility = vipAllowed || maintenanceAllowed || preferenceAllowed || ingressRuntimeAllowed ? Visibility.Visible : Visibility.Collapsed;
        view.IsEnabled = !working && (vipAllowed || maintenanceAllowed || preferenceAllowed || ingressRuntimeAllowed);
        if ((!vipAllowed && view.SelectedIndex == 1) || (!maintenanceAllowed && view.SelectedIndex == 2) || (!preferenceAllowed && view.SelectedIndex == 3) || (!ingressRuntimeAllowed && view.SelectedIndex == 4)) view.SelectedIndex = 0;
        ingressRuntimePanel.Visibility = ingressRuntimeAllowed && view.SelectedIndex == 4 ? Visibility.Visible : Visibility.Collapsed;
        ingressRuntimeRefresh.IsEnabled = !working && ingressRuntimeAllowed;
        configurationPanel.Visibility = view.SelectedIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
        vipPanel.Visibility = vipAllowed && view.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
        preferencePanel.Visibility = preferenceAllowed && view.SelectedIndex == 3 ? Visibility.Visible : Visibility.Collapsed;
        preferenceRefresh.IsEnabled = !working && preferenceAllowed;
        preferenceTarget.IsEnabled = !working && preferenceStatus is not null;
        preferenceReason.IsEnabled = !working && preferenceStatus is not null;
        preferenceReviewButton.IsEnabled = !working && preferenceStatus is not null && preferenceStatus.Revision != ulong.MaxValue && preferenceTarget.SelectedItem is string && !string.IsNullOrWhiteSpace(preferenceReason.Text);
        preferenceApply.IsEnabled = !working && preferenceAllowed && preferenceReview is not null;
        maintenancePanel.Visibility = maintenanceAllowed && view.SelectedIndex == 2 ? Visibility.Visible : Visibility.Collapsed;
        bool mayConnect = !working && !signedIn;
        endpoint.IsEnabled = authentication.IsEnabled = credential.IsEnabled = connect.IsEnabled = mayConnect;
        administrator.IsEnabled = mayConnect && authentication.SelectedIndex == 0;
        signOut.IsEnabled = !working && signedIn;
        refresh.IsEnabled = !working && session?.HaAdministrationMode == "configuration-history";
        operations.IsEnabled = !working && operations.Items.Count > 0;
        bool migration = Selected?.Operation == ConfigurationHaOperation.MigrateAccounts;
        loadReview.Visibility = migration ? Visibility.Visible : Visibility.Collapsed;
        loadReview.IsEnabled = !working && migration;
        reviewDetails.Visibility = migration && review is not null ? Visibility.Visible : Visibility.Collapsed;
        reason.IsEnabled = !working && Selected is not null;
        apply.Content = Selected?.Label ?? T("Exécuter", "Run");
        apply.IsEnabled = !working && status is not null && Selected is not null &&
            !string.IsNullOrWhiteSpace(reason.Text) && (!migration || review is not null);
        vipRefresh.IsEnabled = !working && vipAllowed;
        vipOperations.IsEnabled = !working && vipOperations.Items.Count > 0;
        vipReason.IsEnabled = !working && vipOperations.SelectedItem is VipChoice;
        vipReviewButton.IsEnabled = !working && vipStatus is not null && vipOperations.SelectedItem is VipChoice && !string.IsNullOrWhiteSpace(vipReason.Text);
        vipApply.IsEnabled = !working && vipAllowed && vipReview is not null;
        maintenanceRefresh.IsEnabled = !working && maintenanceAllowed;
        maintenanceReason.IsEnabled = !working && maintenanceStatus is not null;
        maintenanceReviewButton.IsEnabled = !working && maintenanceStatus is not null && maintenanceStatus.Revision != ulong.MaxValue && !string.IsNullOrWhiteSpace(maintenanceReason.Text);
        maintenanceApply.IsEnabled = !working && maintenanceAllowed && maintenanceReview is not null;
    }

    private CultureInfo Culture() => CultureInfo.GetCultureInfo(english ? "en-US" : "fr-FR");

    private string Phase(int phase) => phase switch
    {
        1 => T("Initial", "Initial"),
        2 => T("Titulaire enregistré", "Recorded holder"),
        3 => T("Cession en cours", "Release in progress"),
        4 => T("Cession enregistrée", "Release recorded"),
        _ => T("Invérifiable", "Unverifiable")
    };

    private string Label(ConfigurationHaOperation operation) => operation switch
    {
        ConfigurationHaOperation.Initialize => T("Initialiser le journal", "Initialize the journal"),
        ConfigurationHaOperation.Acquire => T("Acquérir le permis", "Acquire the permit"),
        ConfigurationHaOperation.Release => T("Céder le permis au pair", "Release the permit to the peer"),
        ConfigurationHaOperation.FinishRelease => T("Terminer la cession", "Finish the release"),
        ConfigurationHaOperation.CatchUp => T("Rattraper l’historique", "Catch up the history"),
        ConfigurationHaOperation.ConfirmReplica => T("Confirmer le réplica", "Confirm the replica"),
        ConfigurationHaOperation.MigrateAccounts => T("Migrer les comptes autonomes", "Migrate standalone accounts"),
        _ => throw new ArgumentOutOfRangeException(nameof(operation))
    };

    private string DescribeResult(ConfigurationHaResult result) => result.Operation switch
    {
        ConfigurationHaOperation.CatchUp => result.Applied == true
            ? T($"Révision {result.Revision} appliquée.", $"Revision {result.Revision} applied.")
            : T($"Révision {result.Revision} déjà présente.", $"Revision {result.Revision} already present."),
        ConfigurationHaOperation.ConfirmReplica =>
            T($"Révision {result.Revision} confirmée par le pair.", $"Revision {result.Revision} confirmed by the peer."),
        ConfigurationHaOperation.MigrateAccounts => result.AlreadyCommitted == true
            ? T($"Archivage confirmé pour la révision {result.ConfigurationRevision}.", $"Archive confirmed for revision {result.ConfigurationRevision}.")
            : T($"Migration publiée à la révision {result.ConfigurationRevision}.", $"Migration published at revision {result.ConfigurationRevision}."),
        _ => T("Transition confirmée par le serveur.", "Transition confirmed by the server.")
    };

    private string Failure(Exception error) => error.Message switch
    {
        "http_401" or "http_403" => T("L’accès administrateur est refusé ou a expiré.", "Administrator access was refused or expired."),
        "configuration_authority_busy" => T("Une opération est en cours. Actualisez l’état.", "An operation is in progress. Refresh the status."),
        "configuration_authority_unverifiable" => T("L’autorité de configuration est invérifiable.", "Configuration authority cannot be verified."),
        "ingress_vip_transition_refused" => T("Le serveur a refusé la transition VIP. Actualisez l’état avant de réessayer.", "The server refused the VIP transition. Refresh the status before trying again."),
        "ingress_vip_observation_unavailable" => T("L’observation VIP est indisponible. Actualisez l’état avant toute opération.", "VIP observation is unavailable. Refresh the status before any operation."),
        "configuration_catch_up_refused" => T("Le serveur a refusé le rattrapage.", "The server refused catch-up."),
        "local_accounts_migration_unavailable" => T("La revue de migration est indisponible pour ce nœud.", "The migration review is unavailable on this node."),
        "local_accounts_migration_refused" => T("Le serveur a refusé la migration ou son archivage. Actualisez l’état pour reprendre.",
            "The server refused the migration or archive step. Refresh the status to resume."),
        _ => error is HttpRequestException
            ? T("La réponse du serveur est indisponible. Vérifiez son adresse et son certificat HTTPS.", "The server response is unavailable. Check its address and HTTPS certificate.")
            : T("La réponse ou l’opération est invérifiable. Actualisez l’état avant de réessayer.", "The response or operation cannot be verified. Refresh the status before retrying.")
    };
}
