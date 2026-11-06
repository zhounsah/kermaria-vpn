using System.Collections;
using Kermaria.Rras;

var good = new ReportedRrasSession("principal", "domain", ObservedTunnel.Unknown, 0x10);
var invalid = good with { Tunnel = (ObservedTunnel)1 };
var changing = new ChangingList(good, invalid);
var source = new RrasSessionSource(new Reader(new(SessionReadStatus.Available, changing, null)));
var snapshot = source.Read();
Check(snapshot.Status == SessionReadStatus.Available && snapshot.Sessions.Count == 1 && snapshot.Sessions[0] == good && changing.Enumerations == 1,
    "validated sessions must be captured once");
Check(source.TryCreateObservation(snapshot.Sessions[0], RrasProtocol.Ikev2) is null &&
      source.TryCreateObservation(snapshot.Sessions[0], RrasProtocol.Sstp) is null,
    "ambiguous protocol and unverified certificate must fail closed");
changing.First = invalid;
Check(snapshot.Sessions[0] == good, "published snapshot must not change with source");
foreach (var input in new IReadOnlyList<ReportedRrasSession>[] {
    new ChangingList(invalid, good), new CountMismatch(good, 0), new CountMismatch(good, 2),
    new CountMismatch(good, 4097), new CountMismatch(good, -1) })
{
    var result = new RrasSessionSource(new Reader(new(SessionReadStatus.Available, input, null))).Read();
    Check(result.Status == SessionReadStatus.Unavailable && result.Sessions.Count == 0, "bad or inconsistent source must fail closed");
}
var failed = new RrasSessionSource(new Reader(new(SessionReadStatus.Unavailable, new[] { good }, 5))).Read();
Check(failed.Status == SessionReadStatus.Unavailable && failed.ErrorCode == 5 && failed.Sessions.Count == 0, "discard partial errors");
var thrown = new RrasSessionSource(new ThrowingReader()).Read();
Check(thrown.Status == SessionReadStatus.Unavailable && thrown.Sessions.Count == 0, "reader exception fails closed");
Console.WriteLine("RRAS snapshot: changing source, inconsistent counts and protocol ambiguity passed with doubles.");

static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
sealed class Reader(SessionSnapshot snapshot) : IRrasSessionReader { public SessionSnapshot Read() => snapshot; }
sealed class ThrowingReader : IRrasSessionReader { public SessionSnapshot Read() => throw new InvalidOperationException(); }
sealed class ChangingList(ReportedRrasSession first, ReportedRrasSession later) : IReadOnlyList<ReportedRrasSession>
{
    public ReportedRrasSession First = first;
    public int Enumerations;
    public int Count => 1;
    public ReportedRrasSession this[int index] => index == 0 ? First : throw new ArgumentOutOfRangeException(nameof(index));
    public IEnumerator<ReportedRrasSession> GetEnumerator() { yield return ++Enumerations == 1 ? First : later; }
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
sealed class CountMismatch(ReportedRrasSession item, int count) : IReadOnlyList<ReportedRrasSession>
{
    public int Count => count;
    public ReportedRrasSession this[int index] => index == 0 ? item : throw new ArgumentOutOfRangeException(nameof(index));
    public IEnumerator<ReportedRrasSession> GetEnumerator() { yield return item; }
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
