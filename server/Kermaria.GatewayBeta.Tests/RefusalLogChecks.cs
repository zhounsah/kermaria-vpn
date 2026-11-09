using Kermaria.GatewayBeta;

internal static class RefusalLogChecks
{
    internal static void Run()
    {
        var clock=new TestClock();
        var limiter=new PacketRefusalLogLimiter(clock,TimeSpan.FromSeconds(30));
        var events=new List<(string Reason,long Suppressed)>();
        void Emit(string reason,long suppressed)=>events.Add((reason,suppressed));

        Parallel.For(0,10000,_=>limiter.Record("incoming_policy_denied",Emit));
        if(events.Count!=1 || events[0]!=("incoming_policy_denied",0L)) throw new Exception("Débit concurrent non limité");
        limiter.Record("outgoing_policy_denied",Emit);
        limiter.Record("unknown-1",Emit);
        limiter.Record("unknown-2",Emit);
        if(events.Count!=3 || events[1]!=("outgoing_policy_denied",0L) || events[2]!=("other",0L)) throw new Exception("Catégories non isolées");

        clock.Advance(TimeSpan.FromSeconds(29));
        limiter.Record("incoming_policy_denied",Emit);
        if(events.Count!=3) throw new Exception("Fenêtre expirée prématurément");
        clock.Advance(TimeSpan.FromSeconds(1));
        limiter.Record("incoming_policy_denied",Emit);
        limiter.Record("unknown-3",Emit);
        if(events.Count!=5 || events[3]!=("incoming_policy_denied",10000L) || events[4]!=("other",1L)) throw new Exception("Agrégation incorrecte");
        limiter.Record("incoming_policy_denied",Emit);
        clock.Advance(TimeSpan.FromSeconds(30));
        limiter.Record("incoming_policy_denied",Emit);
        if(events.Count!=6 || events[5]!=("incoming_policy_denied",1L)) throw new Exception("Compteur non réinitialisé");

        var otherPeer=new PacketRefusalLogLimiter(clock,TimeSpan.FromSeconds(30));
        otherPeer.Record("incoming_policy_denied",Emit);
        if(events.Count!=7 || events[6]!=("incoming_policy_denied",0L)) throw new Exception("Pairs non isolés");
    }

    private sealed class TestClock : TimeProvider
    {
        private long timestamp;
        public override long TimestampFrequency=>TimeSpan.TicksPerSecond;
        public override long GetTimestamp()=>Interlocked.Read(ref timestamp);
        internal void Advance(TimeSpan duration)=>Interlocked.Add(ref timestamp,duration.Ticks);
    }
}
