using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Binding = System.Windows.Data.Binding;
using System.Windows.Threading;
using Kermaria.Client.Notifications;
using Kermaria.Client.Preferences;
using Kermaria.Client.Services;
using Kermaria.Client.ViewModels;
using Kermaria.Client.Views;

namespace Kermaria.Client;

public partial class MainWindow : Window
{
    readonly MainViewModel viewModel = new();
    readonly ClientPreferences preferences = ClientPreferences.Load();
    readonly ClientTheme theme = new();
    readonly Dictionary<string, System.Windows.Controls.UserControl> pages = new();
    WindowsNotifications? notifications;
    bool initialized, exitRequested;
    bool updatingSelection;
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(2) };
    readonly System.Windows.Forms.NotifyIcon tray = new() { Icon = System.Drawing.SystemIcons.Application, Text = "Kermaria VPN — LAB_ONLY", Visible = true };
    readonly System.Windows.Forms.ContextMenuStrip trayMenu = new();
    readonly System.Windows.Forms.ToolStripMenuItem trayStatus = new();
    readonly System.Windows.Forms.ToolStripMenuItem trayOpen = new();
    readonly System.Windows.Forms.ToolStripMenuItem trayConnect = new();
    readonly System.Windows.Forms.ToolStripMenuItem trayDisconnect = new();
    readonly System.Windows.Forms.ToolStripMenuItem trayExit = new();

    public MainWindow()
    {
        InitializeComponent();
        if (InitialWindowBounds.TryFit(SystemParameters.WorkArea, Width, Height, MinWidth, MinHeight, out var bounds))
        {
            MinWidth = bounds.MinWidth; MinHeight = bounds.MinHeight;
            Width = bounds.Width; Height = bounds.Height;
            WindowStartupLocation = WindowStartupLocation.Manual;
            Left = bounds.Left; Top = bounds.Top;
        }
        initialized = true;
        DataContext = viewModel;
        viewModel.IsEnglish = preferences.Language == "en";
        preferences.PropertyChanged += PreferencesChanged;
        language.SetBinding(ContentControl.ContentProperty, new Binding(nameof(viewModel.LanguageText)));
        refresh.SetBinding(ContentControl.ContentProperty, new Binding(nameof(viewModel.RefreshText)));
        connect.SetBinding(ContentControl.ContentProperty, new Binding(nameof(viewModel.ConnectText)));
        disconnect.SetBinding(ContentControl.ContentProperty, new Binding(nameof(viewModel.DisconnectText)));
        status.SetBinding(TextBlock.TextProperty, new Binding(nameof(viewModel.StatusText)));
        detail.SetBinding(TextBlock.TextProperty, new Binding(nameof(viewModel.DetailText)));
        profilesTitle.SetBinding(TextBlock.TextProperty, new Binding(nameof(viewModel.ProfilesTitle)));
        profileDetail.SetBinding(TextBlock.TextProperty, new Binding(nameof(viewModel.ProfileDetailText)));
        message.SetBinding(TextBlock.TextProperty, new Binding(nameof(viewModel.Message)));
        trayMenu.Items.AddRange([trayStatus, trayOpen, trayConnect, trayDisconnect, trayExit]);
        tray.ContextMenuStrip = trayMenu; trayStatus.Enabled = false;
        trayOpen.Click += (_, _) => OpenWindow(); tray.DoubleClick += (_, _) => OpenWindow();
        trayConnect.Click += async (_, _) => await viewModel.ConnectCommand.ExecuteAsync();
        trayDisconnect.Click += async (_, _) => await viewModel.DisconnectCommand.ExecuteAsync();
        trayExit.Click += (_, _) => { exitRequested = true; Close(); };
        notifications = new WindowsNotifications(tray, preferences);
        viewModel.StateObserved += ObserveState;
        viewModel.PropertyChanged += (_, _) => RenderControls();
        viewModel.ConnectCommand.CanExecuteChanged += (_, _) => RenderControls();
        viewModel.DisconnectCommand.CanExecuteChanged += (_, _) => RenderControls();
        viewModel.RefreshCommand.CanExecuteChanged += (_, _) => RenderControls();
        timer.Tick += async (_, _) => await viewModel.RefreshCommand.ExecuteAsync();
        Closing += OnClosing;
        Closed += (_, _) => { timer.Stop(); preferences.PropertyChanged -= PreferencesChanged; viewModel.StateObserved -= ObserveState; viewModel.Dispose(); theme.Dispose(); foreach (var page in pages.Values.OfType<IDisposable>()) page.Dispose(); tray.Visible = false; tray.ContextMenuStrip = null; tray.Dispose(); trayMenu.Dispose(); };
        Loaded += async (_, _) => { ShowPage("Overview"); ApplyTheme(); timer.Start(); await viewModel.RefreshCommand.ExecuteAsync(); };
        RenderControls();
    }
    void OpenWindow() { Show(); WindowState = WindowState.Normal; Activate(); }
    void RenderControls()
    {
        updatingSelection = true;
        try
        {
            if (!ReferenceEquals(profileList.ItemsSource, viewModel.Profiles)) profileList.ItemsSource = viewModel.Profiles;
            profileList.SelectedItem = viewModel.SelectedProfile;
        }
        finally { updatingSelection = false; }
        trayStatus.Text = viewModel.StatusText; trayOpen.Text = viewModel.OpenText;
        trayConnect.Text = viewModel.ConnectText; trayDisconnect.Text = viewModel.DisconnectText;
        trayExit.Text = viewModel.IsEnglish ? "Exit" : "Quitter";
        connect.IsEnabled = trayConnect.Enabled = viewModel.ConnectCommand.CanExecute(null);
        disconnect.IsEnabled = trayDisconnect.Enabled = viewModel.DisconnectCommand.CanExecute(null);
        refresh.IsEnabled = viewModel.RefreshCommand.CanExecute(null);
        profileList.IsEnabled = !viewModel.IsBusy;
    }
    void SelectProfile(object sender, SelectionChangedEventArgs e)
    {
        if (!updatingSelection) viewModel.SelectedProfile = profileList.SelectedItem as PilotProfile;
    }
    async void Connect(object sender, RoutedEventArgs e) => await viewModel.ConnectCommand.ExecuteAsync();
    async void Disconnect(object sender, RoutedEventArgs e) => await viewModel.DisconnectCommand.ExecuteAsync();
    async void Refresh(object sender, RoutedEventArgs e) => await viewModel.RefreshCommand.ExecuteAsync();
    void ChangeLanguage(object sender, RoutedEventArgs e)
    {
        preferences.Language = preferences.Language == "fr" ? "en" : "fr";
        preferences.Save();
    }

    void ObserveState(string state) => notifications?.Observe(state);
    void PreferencesChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ClientPreferences.Language)) viewModel.IsEnglish = preferences.Language == "en";
        if (e.PropertyName == nameof(ClientPreferences.Theme)) ApplyTheme();
    }
    void ApplyTheme() { if (initialized) theme.Apply(this, preferences.Theme); }
    void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (!exitRequested)
        {
            var behavior = preferences.CloseBehavior;
            if (behavior == "ask")
            {
                var answer = System.Windows.MessageBox.Show(this,
                    viewModel.IsEnglish ? "Exit Kermaria VPN? Choose No to keep it in the notification area." : "Quitter Kermaria VPN ? Choisissez Non pour conserver l’application dans la zone de notification.",
                    "Kermaria VPN", MessageBoxButton.YesNoCancel, MessageBoxImage.Question);
                if (answer == MessageBoxResult.Cancel) { e.Cancel = true; return; }
                behavior = answer == MessageBoxResult.No ? "tray" : "exit";
            }
            if (behavior == "tray") { e.Cancel = true; Hide(); return; }
        }
        preferences.Save();
    }
    void NavigatePage(object sender, RoutedEventArgs e)
    {
        if (!initialized || sender is not System.Windows.Controls.RadioButton { Tag: string page }) return;
        ShowPage(page);
    }
    void ShowPage(string page)
    {
        if (!initialized || dashboardHost is null || secondaryPageHost is null) return;
        if (page is "Overview" or "Profiles")
        {
            dashboardHost.Visibility = Visibility.Visible; secondaryPageHost.Visibility = Visibility.Collapsed;
            return;
        }
        if (page is not ("Adapters" or "Security" or "Notifications" or "Settings" or "About")) return;
        if (!pages.TryGetValue(page, out var view))
        {
            view = page switch
            {
                "Adapters" => new AdaptersView(preferences), "Security" => new SecurityView(preferences),
                "Notifications" => new NotificationsView(preferences), "Settings" => new SettingsView(preferences),
                _ => new AboutView(preferences)
            };
            pages.Add(page, view);
        }
        // La langue reste accessible quand le tableau de bord est masqué.
        var wrapper = new DockPanel();
        var switchLanguage = new System.Windows.Controls.Button { HorizontalAlignment = System.Windows.HorizontalAlignment.Right, Margin = new Thickness(10), Padding = new Thickness(12, 6, 12, 6), DataContext = viewModel };
        switchLanguage.SetBinding(ContentControl.ContentProperty, new Binding(nameof(viewModel.LanguageText)));
        switchLanguage.Click += ChangeLanguage;
        DockPanel.SetDock(switchLanguage, Dock.Top); wrapper.Children.Add(switchLanguage);
        if (view.Parent is ContentControl previous) previous.Content = null;
        var scroll = new ScrollViewer { Content = view, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        wrapper.Children.Add(scroll); secondaryPageHost.Content = wrapper;
        dashboardHost.Visibility = Visibility.Collapsed; secondaryPageHost.Visibility = Visibility.Visible;
        ApplyTheme();
    }

    // Compatibility for the existing read-only inventory API and its tests.
    internal static string TranslateState(string value, bool english) => value switch { "Up" => english ? "Up" : "Actif", "Down" => english ? "Down" : "Inactif", "NotPresent" => english ? "Not present" : "Absent", "Dormant" => english ? "Dormant" : "En veille", "LowerLayerDown" => english ? "Lower layer down" : "Couche inférieure inactive", "Testing" => english ? "Testing" : "En test", _ => english ? "Unknown" : "Inconnu" };
    public static string AgentStatus(bool available, bool english) => available ? (english ? "VPN state unknown" : "État VPN inconnu") : (english ? "Agent unavailable" : "Agent indisponible");
    public static string AgentDetail(bool available, bool english) => available ? (english ? "Read-only inventory received. The service does not observe the VPN engine or driver state." : "Inventaire en lecture seule reçu. Le service ne surveille pas l’état du moteur VPN ni du pilote.") : (english ? "LAB_ONLY service unavailable or its response is invalid." : "Service LAB_ONLY indisponible ou réponse invalide.");
    public static string AgentAdminDetail(bool available, bool english) => available ? (english ? "LAB_ONLY service: read-only inventory. No privileged actions are available." : "Service LAB_ONLY : inventaire en lecture seule. Aucune action privilégiée n’est disponible.") : (english ? "LAB_ONLY service unavailable; inventory is inaccessible. No privileged actions are available." : "Service LAB_ONLY indisponible : inventaire inaccessible. Aucune action privilégiée n’est disponible.");
    public static async Task<AgentSnapshot?> ReadAgentOrUnavailableAsync(Func<Task<AgentSnapshot>> read) { try { return await read(); } catch (Exception ex) when (ex is IOException or InvalidDataException or TimeoutException or OperationCanceledException or JsonException) { return null; } }
}
