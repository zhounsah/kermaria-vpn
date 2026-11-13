using Kermaria.Agent;
using System.Reflection;
using System.Runtime.InteropServices;

// Événements Windows locaux : aucun adaptateur, pilote ni trafic réseau.
internal static class WintunEventWaitChecks
{
    internal static async Task Run()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var signal = new EventWaitHandle(false, EventResetMode.AutoReset);
        Task pending = WintunEventWait.WaitAsync(signal, timeout.Token);
        if (pending.IsCompleted) throw new Exception("Attente terminée sans signal");
        signal.Set();
        await pending.WaitAsync(timeout.Token);
        using (var cancel = new CancellationTokenSource())
        {
            pending = WintunEventWait.WaitAsync(signal, cancel.Token);
            if (pending.IsCompleted) throw new Exception("Événement consommé plus d'une fois");
            cancel.Cancel();
            try { await pending; throw new Exception("Annulation ignorée"); }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        }
        // Le nettoyage d'une attente annulée ne ferme pas l'événement de l'appelant.
        signal.Set();
        await WintunEventWait.WaitAsync(signal, timeout.Token).WaitAsync(timeout.Token);
        for (int i = 0; i < 100; i++)
        {
            using var cancel = new CancellationTokenSource();
            pending = WintunEventWait.WaitAsync(signal, cancel.Token);
            signal.Set();
            cancel.Cancel();
            try { await pending; } catch (OperationCanceledException) { }
            signal.WaitOne(0); // Vide un éventuel signal perdu dans la course.
        }
        await DeviceChecks();
    }

    private static int receives;
    private static int available;
    private static int getEventCalls;
    private static IntPtr eventHandle;
    private static IntPtr Receive(IntPtr session, out uint size)
    {
        Interlocked.Increment(ref receives);
        if (Interlocked.Exchange(ref available, 0) == 0)
        {
            size = 0;
            Marshal.SetLastPInvokeError(259);
            return IntPtr.Zero;
        }
        size = 1;
        IntPtr packet = Marshal.AllocHGlobal(1);
        Marshal.WriteByte(packet, 42);
        return packet;
    }
    private static void Release(IntPtr session, IntPtr packet) => Marshal.FreeHGlobal(packet);
    private static IntPtr GetEvent(IntPtr session) { Interlocked.Increment(ref getEventCalls); return eventHandle; }
    private static void End(IntPtr session) { }

    private static WintunDevice FakeDevice(EventWaitHandle signal)
    {
        var type = typeof(WintunDevice);
        var instance = (WintunDevice)Activator.CreateInstance(type, nonPublic: true)!;
        const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
        void Set(string name, object value) => type.GetField(name, flags)!.SetValue(instance, value);
        void Bind(string name, string method)
        {
            FieldInfo field = type.GetField(name, flags)!;
            field.SetValue(instance, Delegate.CreateDelegate(field.FieldType, typeof(WintunEventWaitChecks).GetMethod(method, BindingFlags.Static | BindingFlags.NonPublic)!));
        }
        // Faux module et session ; les délégués restent entièrement en mémoire.
        Set("library", new IntPtr(-1)); Set("session", new IntPtr(1));
        Bind("receivePacket", nameof(Receive)); Bind("releasePacket", nameof(Release));
        Bind("getReadWaitEvent", nameof(GetEvent)); Bind("endSession", nameof(End));
        eventHandle = signal.SafeWaitHandle.DangerousGetHandle();
        return instance;
    }

    private static async Task DeviceChecks()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var signal = new EventWaitHandle(false, EventResetMode.AutoReset);
        using var device = FakeDevice(signal);
        receives = 0; available = 0; getEventCalls = 0;
        Task<byte[]> pending = device.ReadPacketAsync(timeout.Token).AsTask();
        await Task.Delay(100, timeout.Token);
        if (pending.IsCompleted || receives != 1) throw new Exception("Lecture inactive sondée");
        Volatile.Write(ref available, 1); signal.Set();
        if ((await pending.WaitAsync(timeout.Token))[0] != 42) throw new Exception("Paquet non reçu");
        var waitField = typeof(WintunDevice).GetField("readEvent", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var cached = (EventWaitHandle)waitField.GetValue(device)!;
        var cachedHandle = cached.SafeWaitHandle;
        using (var cancel = new CancellationTokenSource())
        {
            pending = device.ReadPacketAsync(cancel.Token).AsTask();
            cancel.Cancel();
            try { await pending; throw new Exception("Lecture non annulée"); }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        }
        pending = device.ReadPacketAsync(timeout.Token).AsTask();
        if (getEventCalls != 1 || !ReferenceEquals(cached, waitField.GetValue(device)))
            throw new Exception("Événement Wintun non réutilisé");
        device.Dispose();
        try { await pending.WaitAsync(timeout.Token); throw new Exception("Fermeture ignorée"); }
        catch (ObjectDisposedException) { }
        if (!cachedHandle.IsClosed) throw new Exception("Duplicata non libéré");
        signal.Set(); // Le handle source n'a pas été fermé par le dispositif.
        if (!signal.WaitOne(0)) throw new Exception("Handle source fermé");

        // Le signal, l'annulation et Dispose peuvent arriver simultanément.
        for (int i = 0; i < 100; i++)
        {
            using var raceSignal = new EventWaitHandle(false, EventResetMode.AutoReset);
            using var raceDevice = FakeDevice(raceSignal);
            using var cancel = new CancellationTokenSource();
            available = 0;
            Task<byte[]> reading = raceDevice.ReadPacketAsync(cancel.Token).AsTask();
            await Task.WhenAll(Task.Run(() => raceSignal.Set()), Task.Run(cancel.Cancel), Task.Run(raceDevice.Dispose)).WaitAsync(timeout.Token);
            try { await reading.WaitAsync(timeout.Token); throw new Exception("Lecture vide terminée"); }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
            catch (ObjectDisposedException) { }
            raceSignal.Set();
            if (!raceSignal.WaitOne(0)) throw new Exception("Handle source fermé pendant la course");
        }
    }
}
