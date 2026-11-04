using System.Collections.ObjectModel;
using System.ComponentModel;
using Kermaria.Client.Inventory;
using Kermaria.Client.Preferences;
using UserControl = System.Windows.Controls.UserControl;
namespace Kermaria.Client.Views;
public partial class AdaptersView : UserControl, INotifyPropertyChanged
{
 public ClientPreferences Preferences { get; }
 public Localization L { get; }
 public ObservableCollection<AdapterRow> Adapters { get; } = new();
 private AdapterInventoryResult? result;
 public string InventoryMessage => result is null ? L["InventoryUnavailable"] : !result.IsAvailable ? (result.IsPartial ? L["InventoryPartial"] : L["InventoryUnavailable"]) : result.Adapters.Count == 0 ? L["InventoryEmpty"] : $"{L["InventoryFound"]} : {result.Adapters.Count}";
 public event PropertyChangedEventHandler? PropertyChanged;
 public AdaptersView() : this(ClientPreferences.Load()) { }
 public AdaptersView(ClientPreferences preferences) { Preferences = preferences; L = new(preferences); InitializeComponent(); DataContext = this; UpdateHeaders(); L.PropertyChanged += (_, _) => UpdateHeaders(); L.PropertyChanged += (_, _) => PropertyChanged?.Invoke(this, new(nameof(InventoryMessage))); Refresh(); }
 private void UpdateHeaders() { nameColumn.Header = L["AdapterName"]; stateColumn.Header = L["AdapterState"]; idColumn.Header = L["AdapterId"]; ipColumn.Header = L["AdapterIp"]; macColumn.Header = L["AdapterMac"]; pnpColumn.Header = L["AdapterPnp"]; driverColumn.Header = L["AdapterDriver"]; }

 private void Refresh_Click(object sender, System.Windows.RoutedEventArgs e) => Refresh();
 public void Refresh() { result = VpnAdapterInventory.Read(); Adapters.Clear(); foreach (var item in result.Adapters) Adapters.Add(new(item, L)); PropertyChanged?.Invoke(this, new(nameof(InventoryMessage))); }
}
public sealed class AdapterRow : INotifyPropertyChanged
{
 private readonly VpnAdapter adapter; private readonly Localization text;
 public string Name => adapter.Name;
 public Guid InterfaceId => adapter.InterfaceId;
 public string StateDisplay => text[adapter.InterfaceState];
 public string IpDisplay => adapter.IpAddresses ?? text["Unavailable"];
 public string MacDisplay => adapter.MacAddress ?? text["Unavailable"];
 public string PnpDisplay => adapter.PnpInstanceId ?? text["Unavailable"];
 public string DriverDisplay => adapter.DriverVersion ?? text["Unavailable"];
 public event PropertyChangedEventHandler? PropertyChanged;
 internal AdapterRow(VpnAdapter adapter, Localization text) { this.adapter = adapter; this.text = text; System.ComponentModel.PropertyChangedEventManager.AddHandler(text, Changed, ""); }
 private void Changed(object? sender, PropertyChangedEventArgs e) => PropertyChanged?.Invoke(this, new(null));
}
