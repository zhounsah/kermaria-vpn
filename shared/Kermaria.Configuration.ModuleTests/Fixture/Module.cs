using System.Text.Json;
using Kermaria.Configuration;
namespace IndependentFixture;
public sealed class Module:IProductModule
{
 public string Id=>"example";
 public string Version=>
#if MODULE_NATIVE
 "native";
#elif MODULE_V2
 "2";
#else
 "1";
#endif
 public bool RequiresDataAdmission=>false;
#if MODULE_NATIVE
 [System.Runtime.InteropServices.DllImport("fixture-parent.dll")]private static extern int parent_value();
 public Task StartAsync(JsonElement settings,CancellationToken stop){if(parent_value()!=37)throw new InvalidOperationException("Native fixture returned wrong value");return Task.CompletedTask;}
#else
 public Task StartAsync(JsonElement settings,CancellationToken stop)=>Task.CompletedTask;
#endif
 public Task StopAsync(CancellationToken stop)=>Task.CompletedTask;
 public ValueTask DisposeAsync()=>ValueTask.CompletedTask;
}
