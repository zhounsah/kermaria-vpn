using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Kermaria.Agent;

internal sealed class WindowsRouteChangeSource : IDisposable
{
    // La référence reste ancrée jusqu'à confirmation de l'annulation native.
    private static readonly ConcurrentDictionary<IntPtr, WindowsRouteChangeSource> Active = new();
    private readonly RouteChanged callback;
    private IntPtr handle;
    private long generation;
    internal long Generation => Interlocked.Read(ref generation);

    internal WindowsRouteChangeSource()
    {
        callback = (_, _, _) => Interlocked.Increment(ref generation);
        uint result = NotifyRouteChange2(2, callback, IntPtr.Zero, false, out handle);
        if (result != 0) throw new Win32Exception((int)result);
        Active[handle] = this;
    }

    public void Dispose()
    {
        lock (this)
        {
            if (handle == IntPtr.Zero) return;
            // Le callback ne prend aucun verrou et n'appelle aucune API native.
            uint result = CancelMibChangeNotify2(handle);
            if (result != 0) throw new Win32Exception((int)result);
            Active.TryRemove(handle, out _);
            handle = IntPtr.Zero;
            GC.KeepAlive(callback);
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void RouteChanged(IntPtr context, IntPtr row, uint notificationType);
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint NotifyRouteChange2(ushort family, RouteChanged callback, IntPtr context,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification, out IntPtr notificationHandle);
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint CancelMibChangeNotify2(IntPtr notificationHandle);
}
