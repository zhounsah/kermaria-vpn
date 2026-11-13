using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using Kermaria.Agent;

// LAB_ONLY: all IOCTL, control and transport objects are fakes; no real VPN.
internal static class AdversarialPumpTest
{
    private static readonly byte[] Id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
    private static readonly byte[] Mac = [2,0,0,0,0,1];
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);
    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    private sealed class Control(ConcurrentQueue<string> events) : ISessionControlLab
    {
        internal bool BlockRenew;
        internal readonly TaskCompletionSource RenewEntered=Signal();
        internal readonly ManualResetEventSlim ReleaseRenew=new();
        public void VerifyCapabilities() => events.Enqueue("caps");
        public DriverIdentityLab QueryIdentity(ulong luid) => new(luid,7,Id,Mac);
        public DriverIdentityLab BindIdentity(ulong luid) => new(luid,7,Id,Mac);
        private static void Respond(SessionLeaseProtocolLab proposal, ulong deadline)
        {
            var response=new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
            BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8),deadline); proposal.AcceptResponse(response);
        }
        public void ActivateLease(SessionLeaseProtocolLab proposal,ulong ttl)
        { _=proposal.BeginActivate(ttl); Respond(proposal,100); events.Enqueue("activate"); }
        public void RenewLease(SessionLeaseProtocolLab proposal,ulong ttl)
        {
            _=proposal.BeginRenew(ttl); events.Enqueue("renew_enter"); RenewEntered.TrySetResult();
            if(BlockRenew && !ReleaseRenew.Wait(Limit)) throw new TimeoutException("renew fake blocked");
            Respond(proposal,101); events.Enqueue("renew_exit");
        }
        public void RevokeLease(SessionLeaseProtocolLab proposal) { _=proposal.Revoke(); events.Enqueue("revoke"); }
        public void Dispose() => events.Enqueue("control_close");
    }
    private sealed class Io : IDriverControlIoLab
    {
        internal bool BlockTx, DenyRx;
        internal readonly TaskCompletionSource TxEntered=Signal(), RxDenied=Signal();
        internal readonly ManualResetEventSlim ReleaseTx=new();
        public uint Call(uint code,byte[] input,byte[]? output)
        {
            if(code==DriverFrameEndpointLab.TxPullCode) {
                TxEntered.TrySetResult();
                if(BlockTx) {
                    if(!ReleaseTx.Wait(Limit)) throw new TimeoutException("TX fake blocked");
                    Array.Fill(output!, (byte)0x55,0,60); return 60;
                }
                return 0;
            }
            if(code==DriverFrameEndpointLab.RxPushCode && DenyRx) {
                RxDenied.TrySetResult(); throw new IOException("RX fake denied");
            }
            throw new Exception("unexpected fake IOCTL");
        }
        public void Dispose() { }
    }
    private sealed class Transport(FrameBridgeBinding binding, ConcurrentQueue<string> events) : ILabFrameEndpoint,IAsyncDisposable
    {
        internal Task? WaitBeforeRx;
        internal bool DeliverRx;
        internal readonly TaskCompletionSource Fault=Signal(), ReadFailed=Signal(), BridgeCancelled=Signal();
        private CancellationTokenRegistration cancellationRegistration;
        internal int Writes;
        public FrameBridgeBinding Binding=>binding;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
        {
            cancellationRegistration = token.Register(() => BridgeCancelled.TrySetResult());
            if(DeliverRx) {
                DeliverRx=false;
                if(WaitBeforeRx is not null) await WaitBeforeRx.WaitAsync(token);
                return new byte[60];
            }
            await Fault.Task.WaitAsync(token); ReadFailed.TrySetResult(); throw new IOException("QUIC fake lost");
        }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame,CancellationToken token)
        { Interlocked.Increment(ref Writes); return ValueTask.CompletedTask; }
        public ValueTask DisposeAsync() { cancellationRegistration.Dispose(); events.Enqueue("transport_close"); return ValueTask.CompletedTask; }
    }
    private static QuicTransportOptionsLab Options() => new(new(IPAddress.Loopback,0),new(IPAddress.Loopback,443),
        "localhost",null!,null!,new("unused","org-a","hub-a","unused",1));
    private static AuthorizedSessionProfileLab Profile()=>new(42,Id,Mac,"org-a","hub-a");
    private static Task<SessionResultLab> Start(Control control, Io io, ConcurrentQueue<string> events,
        Action<Transport> save, TimeSpan interval)
    {
        return SessionOrchestratorLab.RunCoreAsync(Profile(),Options(),()=>control,
            (options,_) => { var t=new Transport(options.Binding,events); save(t); return Task.FromResult<IAsyncDisposable>(t); },
            CancellationToken.None,runFrames:async (c,identity,binding,t,lease,token) => {
                await using var adapter=new DriverFrameEndpointLab(io,identity,binding.Organization,binding.Hub,binding.Session);
                await SessionOrchestratorLab.RunFramesWithRenewalAsync(c,lease,binding,adapter,(Transport)t,token,interval);
            });
    }
    private static async Task ExpectIo(Task task)
    { try { await task.WaitAsync(Limit); throw new Exception("expected failure"); } catch(IOException) { } }
    private static int Index(string[] events,string item)=>Array.IndexOf(events,item);
    private static async Task Main()
    {
        // RX fails while synchronous TX is still inside the fake IOCTL. The
        // late TX frame must not be sent and the handle must remain open until
        // both pump directions return.
        var events=new ConcurrentQueue<string>(); var control=new Control(events); var io=new Io { BlockTx=true,DenyRx=true };
        Transport? transport=null;
        var task=Start(control,io,events,t => { transport=t; t.DeliverRx=true; t.WaitBeforeRx=io.TxEntered.Task; },TimeSpan.FromSeconds(10));
        await io.RxDenied.Task.WaitAsync(Limit);
        await transport!.BridgeCancelled.Task.WaitAsync(Limit);
        Check(!task.IsCompleted && !events.Contains("control_close"),"closed while TX in flight");
        io.ReleaseTx.Set(); await ExpectIo(task);
        Check(transport is not null && transport.Writes==0,"late TX transmitted after cancellation");
        var finished=events.ToArray(); Check(Index(finished,"revoke")>=0 && Index(finished,"revoke")<Index(finished,"control_close") && Index(finished,"control_close")<Index(finished,"transport_close"),"shutdown order");
        // A renewal already inside a synchronous fake IOCTL cannot be canceled.
        events=new(); control=new(events) { BlockRenew=true }; io=new(); transport=null;
        task=Start(control,io,events,t=>transport=t,TimeSpan.FromMilliseconds(20));
        await control.RenewEntered.Task.WaitAsync(Limit); Check(transport is not null,"transport absent");
        transport!.Fault.TrySetResult(); await transport.ReadFailed.Task.WaitAsync(Limit);
        await transport.BridgeCancelled.Task.WaitAsync(Limit);
        Check(!task.IsCompleted && !events.Contains("control_close"),"closed while renew in flight");
        control.ReleaseRenew.Set(); await ExpectIo(task);
        finished=events.ToArray(); Check(Index(finished,"renew_enter")>=0 &&
            Index(finished,"renew_enter")<Index(finished,"revoke") &&
            Index(finished,"revoke")<Index(finished,"control_close"),"renew/revoke drain order");
        Console.WriteLine("LAB_ONLY: RX refuse et perte QUIC pendant IOCTL synchrones simules ; drainage verifie");
    }
}
