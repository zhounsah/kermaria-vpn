using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal static class LocalHostPipe
{
    internal static PipeSecurity Security()
    {
        var acl=new PipeSecurity();acl.SetAccessRuleProtection(true,false);
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.AnonymousSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),PipeAccessRights.FullControl,AccessControlType.Allow));
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null),PipeAccessRights.ReadWrite|PipeAccessRights.ReadPermissions|PipeAccessRights.Synchronize,AccessControlType.Allow));
        return acl;
    }
    internal static async Task RunAsync(string name,HostCoordinator coordinator,CancellationToken stop)
    {
        while(!stop.IsCancellationRequested)
        {
            using var pipe=NamedPipeServerStreamAcl.Create(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.FirstPipeInstance,4096,4096,Security());
            await pipe.WaitForConnectionAsync(stop);
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(stop);timeout.CancelAfter(TimeSpan.FromSeconds(20));
            byte[]? request=null,response=null;
            try
            {
                bool system=false,admin=false,local=false;
                pipe.RunAsClient(()=>
                {
                    using var identity=WindowsIdentity.GetCurrent(true)??throw new UnauthorizedAccessException("Client pipe non identifié.");
                    var principal=new WindowsPrincipal(identity);
                    local=!principal.IsInRole(new SecurityIdentifier(WellKnownSidType.NetworkSid,null))&&!identity.IsAnonymous;
                    system=identity.IsSystem;admin=principal.IsInRole(WindowsBuiltInRole.Administrator);
                });
                if(!local||!system&&!admin)throw new UnauthorizedAccessException("Client pipe local refusé.");
                request=await NativeHostFrames.ReadAsync(pipe,timeout.Token);
                var parsed=NativeHostFrames.Parse(request);
                response=await coordinator.HandleAsync(parsed,system,timeout.Token);
                await NativeHostFrames.WriteAsync(pipe,response,timeout.Token);
            }
            catch(Exception error) when(error is not OutOfMemoryException and not StackOverflowException)
            {
                HostAudit.Log.Resource("pipe.request-rejected",Guid.Empty.ToString("D"),error.HResult);
                if(pipe.IsConnected&&!timeout.IsCancellationRequested)
                {
                    response=System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new NativeBackendReply(false,"request-rejected"),ManagedNativeContract.Json);
                    try{await NativeHostFrames.WriteAsync(pipe,response,timeout.Token);}catch(IOException){}
                }
            }
            finally {if(request is not null)CryptographicOperations.ZeroMemory(request);if(response is not null)CryptographicOperations.ZeroMemory(response);}
        }
    }
}
