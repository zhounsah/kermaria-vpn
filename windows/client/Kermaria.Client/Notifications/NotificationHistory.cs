using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using Kermaria.Client.Preferences;

namespace Kermaria.Client.Notifications;

// Process-local observations, not an OS delivery receipt or a durable audit log.
public sealed class NotificationHistory
{
    private static readonly ConditionalWeakTable<ClientPreferences, NotificationHistory> Shared = new();
    private readonly ObservableCollection<NotificationObservation> items = new();
    private readonly ClientPreferences preferences;
    public ReadOnlyObservableCollection<NotificationObservation> Items { get; }
    public static NotificationHistory For(ClientPreferences preferences) => Shared.GetValue(preferences, p => new(p));
    public NotificationHistory(ClientPreferences preferences) { this.preferences = preferences; Items = new(items); }
    internal void Add(string state, DateTimeOffset time)
    {
        items.Insert(0, new(state, time, preferences));
        if (items.Count > 100) items.RemoveAt(items.Count - 1);
    }
}
public sealed class NotificationObservation : INotifyPropertyChanged
{
    private readonly Localization text;
    public string State { get; }
    public DateTimeOffset ObservedAt { get; }
    public string LocalTime => ObservedAt.LocalDateTime.ToString("g");
    public string Display => text[State == "Unavailable" ? "UnavailableState" : State];
    public event PropertyChangedEventHandler? PropertyChanged;
    internal NotificationObservation(string state, DateTimeOffset observedAt, ClientPreferences preferences)
    {
        State = state; ObservedAt = observedAt; text = new(preferences);
        text.PropertyChanged += (_, _) => PropertyChanged?.Invoke(this, new(nameof(Display)));
    }
}
