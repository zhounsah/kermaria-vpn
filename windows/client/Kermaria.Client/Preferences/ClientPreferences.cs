using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text.Json;

namespace Kermaria.Client.Preferences;

// User-local UI choices only: no machine policy or connection settings.
public sealed class ClientPreferences : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    private string language = "fr", theme = "system", closeBehavior = "ask";
    private bool notificationsEnabled = true;
    public string Language { get => language; set => Set(ref language, value is "en" ? "en" : "fr"); }
    public string Theme { get => theme; set => Set(ref theme, value is "light" or "dark" ? value : "system"); }
    public string CloseBehavior { get => closeBehavior; set => Set(ref closeBehavior, value is "exit" or "tray" ? value : "ask"); }
    public bool NotificationsEnabled { get => notificationsEnabled; set => Set(ref notificationsEnabled, value); }
    private string statusKey = "";
    public string SaveStatus => statusKey.Length == 0 ? "" : new Localization(this)[statusKey];
    public void SetLanguage(string language) => Language = language;
    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null) { if (EqualityComparer<T>.Default.Equals(field, value)) return; field = value; PropertyChanged?.Invoke(this, new(name)); if (name == nameof(Language)) PropertyChanged?.Invoke(this, new(nameof(SaveStatus))); }
    private static string PathName => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KermariaVPN", "ui-preferences.json");
    public static ClientPreferences Load()
    {
        try { if (!File.Exists(PathName)) return new(); if (new FileInfo(PathName).Length > 8192) throw new InvalidDataException(); return JsonSerializer.Deserialize<ClientPreferences>(File.ReadAllText(PathName)) ?? new(); }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or NotSupportedException) { return new() { statusKey = "LoadFailed" }; }
    }
    public bool Save()
    {
        try { Directory.CreateDirectory(Path.GetDirectoryName(PathName)!); File.WriteAllText(PathName, JsonSerializer.Serialize(this)); statusKey = "Saved"; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException) { statusKey = "SaveFailed"; }
        PropertyChanged?.Invoke(this, new(nameof(SaveStatus))); return statusKey == "Saved";
    }
}
