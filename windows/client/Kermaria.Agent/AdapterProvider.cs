namespace Kermaria.Agent;

// Internal LAB_ONLY preparation. This is not a Windows device or wire contract.
public sealed record AdapterOpenRequest(Guid InstanceId, int MaximumFrameBytes);

public enum AdapterOpenFailure
{
    InvalidRequest,
    DriverAndEngineNotAvailable
}

public sealed record AdapterOpenResult(AdapterOpenFailure Failure);

public interface IAdapterProvider
{
    ValueTask<AdapterOpenResult> OpenAsync(AdapterOpenRequest request, CancellationToken cancellationToken);
}

// No successful result or adapter handle exists until a real provider is implemented.
public sealed class UnavailableAdapterProvider : IAdapterProvider
{
    public const int MinimumFrameBytes = 60;
    public const int MaximumFrameBytes = 1518;

    public ValueTask<AdapterOpenResult> OpenAsync(AdapterOpenRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(request);
        var valid = request.InstanceId != Guid.Empty &&
            request.MaximumFrameBytes is >= MinimumFrameBytes and <= MaximumFrameBytes;
        return ValueTask.FromResult(new AdapterOpenResult(valid
            ? AdapterOpenFailure.DriverAndEngineNotAvailable
            : AdapterOpenFailure.InvalidRequest));
    }
}
