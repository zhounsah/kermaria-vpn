using Kermaria.Client.Preferences;
using System.Windows.Forms;

namespace Kermaria.Client.Notifications;

// Call on the UI thread with fresh verified IPC states; Unavailable is the shell's synthetic state.
public sealed class WindowsNotifications
{
    private readonly NotifyIcon icon;
    private readonly ClientPreferences preferences;
    private readonly Localization text;
    private string? previous;
    public NotificationHistory History { get; }
    public WindowsNotifications(NotifyIcon icon, ClientPreferences preferences) : this(icon, preferences, NotificationHistory.For(preferences)) { }
    public WindowsNotifications(NotifyIcon icon, ClientPreferences preferences, NotificationHistory history)
    { this.icon = icon; this.preferences = preferences; History = history; text = new(preferences); }
    public void Observe(string state)
    {
        if (state is not ("Connected" or "Disconnected" or "Error" or "Quarantine" or "Unavailable" or "Connecting" or "Disconnecting")) return;
        string? old = previous; previous = state;
        if (old == state) return;
        History.Add(state, DateTimeOffset.Now);
        if (old is null || !preferences.NotificationsEnabled || state is "Connecting" or "Disconnecting") return;
        icon.ShowBalloonTip(5000, "Kermaria VPN", text[state == "Unavailable" ? "UnavailableState" : state], state is "Error" or "Quarantine" or "Unavailable" ? ToolTipIcon.Warning : ToolTipIcon.Info);
    }
}
