using Npgsql;

namespace SentinelX.LabReceiver;

internal sealed class LiveWakeup(PostgresEventStore store) : IAsyncDisposable
{
    internal static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(200);
    private NpgsqlConnection? connection;
    private long retryAfter;

    internal async Task Subscribe(CancellationToken token)
    {
        if (connection is not null || Environment.TickCount64 < retryAfter)
            return;
        try
        {
            connection = await store.OpenLiveListener(token);
        }
        catch (NpgsqlException) when (!token.IsCancellationRequested)
        {
            retryAfter = Environment.TickCount64 + 1_000;
        }
    }

    internal async Task Wait(CancellationToken token)
    {
        if (connection is not null)
        {
            try
            {
                await connection.WaitAsync(PollInterval, token);
                return;
            }
            catch (NpgsqlException) when (!token.IsCancellationRequested)
            {
                await DisposeAsync();
            }
        }
        await Task.Delay(PollInterval, token);
    }

    public async ValueTask DisposeAsync()
    {
        if (connection is { } opened)
        {
            connection = null;
            await opened.DisposeAsync();
        }
    }
}
