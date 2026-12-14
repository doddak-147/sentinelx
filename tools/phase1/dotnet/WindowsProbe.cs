using System.ComponentModel;
using System.Diagnostics.Eventing.Reader;
using System.Diagnostics.Tracing;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Diagnostics.Tracing.Session;

[SupportedOSPlatform("windows")]
internal static class WindowsProbe
{
    public static async Task Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        var admin = principal.IsInRole(WindowsBuiltInRole.Administrator);
        using var fixture = new FixtureProvider();

        var results = new
        {
            os = Environment.OSVersion.Version.ToString(),
            elevated = admin,
            fixture_etw = await ObserveFixture(fixture),
            kernel_process_metadata = ProviderStatus("Microsoft-Windows-Kernel-Process"),
            system_bookmark = SystemBookmark(),
            sysmon_channel = ChannelStatus("Microsoft-Windows-Sysmon/Operational"),
            security_channel = ChannelStatus("Security")
        };
        Console.WriteLine(JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true }));
    }

    internal static async Task<int> ObserveLaunches()
    {
        var provider = Guid.Parse("a546de89-5aa8-4b07-b207-36899ce24412");
        var complete = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var markers = new List<(int Pid, int Action)>();
        try
        {
            using var session = new TraceEventSession($"SentinelX-Observation-{Guid.NewGuid():N}");
            if (!session.EnableProvider(provider))
                throw new InvalidOperationException("Fixture ETW provider could not be enabled.");
            var source = session.Source;
            source.Dynamic.All += data =>
            {
                if (data.ProviderGuid != provider || (int)data.ID != 1 || markers.Count >= 4 ||
                    data.PayloadNames.Length != 1 || data.PayloadValue(0) is not int action || action is < 1 or > 3)
                    return;
                markers.Add((data.ProcessID, action));
                if (markers.Count >= 3)
                    complete.TrySetResult();
            };
            var reader = Task.Run(() => source.Process());
            try
            {
                Console.WriteLine("fixture-etw-ready");
                await Task.WhenAny(complete.Task, reader, Task.Delay(TimeSpan.FromSeconds(20)));
            }
            finally
            {
                session.Stop();
                await reader.WaitAsync(TimeSpan.FromSeconds(5));
            }
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                provider, lost = source.EventsLost,
                markers = markers.Select(item => new { pid = item.Pid, action = item.Action })
            }));
            return markers.Count == 3 && source.EventsLost == 0 ? 0 : 1;
        }
        catch (Exception error) when (error is UnauthorizedAccessException or Win32Exception or InvalidOperationException
            or TimeoutException or System.Runtime.InteropServices.COMException)
        {
            Console.Error.WriteLine(Status(error));
            return 1;
        }
    }

    private static async Task<string> ObserveFixture(FixtureProvider fixture)
    {
        using var session = new TraceEventSession($"SentinelX-Phase1-{Guid.NewGuid():N}");
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            if (!session.EnableProvider(fixture.Guid))
                return "enable-rejected";
            var source = session.Source;
            source.Dynamic.All += data =>
            {
                if (data.ProviderGuid == fixture.Guid && (int)data.ID == 1 &&
                    data.PayloadValue(0) is int marker && marker == 42)
                    received.TrySetResult();
            };
            var consumer = Task.Run(() => source.Process());
            try
            {
                for (var attempt = 0; attempt < 20 && !received.Task.IsCompleted && !consumer.IsCompleted; attempt++)
                {
                    fixture.Marker(42);
                    await Task.WhenAny(received.Task, Task.Delay(250));
                }
                return received.Task.IsCompletedSuccessfully ? "fixture-observed" : "fixture-not-observed";
            }
            finally
            {
                session.Stop();
                await consumer.WaitAsync(TimeSpan.FromSeconds(5));
            }
        }
        catch (Exception error) when (error is UnauthorizedAccessException or Win32Exception or InvalidOperationException
                                     or TimeoutException or System.Runtime.InteropServices.COMException)
        {
            return Status(error);
        }
    }

    private static string SystemBookmark()
    {
        // Read only the event metadata needed for this test and never print host record IDs.
        var query = new EventLogQuery("System", PathType.LogName,
            "*[System[Provider[@Name='EventLog'] and EventID=6005]]") { ReverseDirection = true };
        try
        {
            using var reader = new EventLogReader(query) { BatchSize = 1 };
            using var first = reader.ReadEvent(TimeSpan.FromSeconds(2));
            return first is null ? "no-matching-record" : ResumeBookmark(query, first);
        }
        catch (Exception error) when (error is EventLogException or UnauthorizedAccessException)
        {
            return Status(error);
        }
    }

    private static string ResumeBookmark(EventLogQuery query, EventRecord first)
    {
        using var seek = new EventLogReader(query) { BatchSize = 1 };
        seek.Seek(first.Bookmark, 0);
        using var atBookmark = seek.ReadEvent(TimeSpan.FromSeconds(2));
        if (atBookmark is null || atBookmark.RecordId != first.RecordId)
            return "bookmark-mismatch";

        seek.Seek(first.Bookmark, 1);
        using var next = seek.ReadEvent(TimeSpan.FromSeconds(2));
        return next is null ? "bookmark-match-end-of-results" :
            next.RecordId < first.RecordId ? "bookmark-match-resumed" : "bookmark-resume-mismatch";
    }

    private static string ProviderStatus(string name)
    {
        try
        {
            using var metadata = new ProviderMetadata(name);
            return metadata.Id != Guid.Empty ? "registered" : "empty-id";
        }
        catch (Exception error) when (error is EventLogException or UnauthorizedAccessException)
        {
            return Status(error);
        }
    }

    private static string ChannelStatus(string name)
    {
        try
        {
            using var channel = new EventLogConfiguration(name);
            if (!channel.IsEnabled)
                return "disabled";
            // Opening a query checks read access without reading any log record.
            using var reader = new EventLogReader(new EventLogQuery(name, PathType.LogName, "*[System[EventID=0]]"));
            return "enabled-query-opened";
        }
        catch (Exception error) when (error is EventLogException or UnauthorizedAccessException)
        {
            return Status(error);
        }
    }

    private static string Status(Exception error) => error switch
    {
        EventLogNotFoundException => "not-found",
        UnauthorizedAccessException => "permission-denied",
        Win32Exception { NativeErrorCode: 5 } => "permission-denied",
        _ when (error.HResult & 0xffff) == 5 => "permission-denied",
        TimeoutException => "timeout",
        _ => $"{error.GetType().Name}:0x{error.HResult:x8}"
    };

    [EventSource(Name = "SentinelX-Phase1-Fixture")]
    private sealed class FixtureProvider : EventSource
    {
        [Event(1)]
        public void Marker(int value) => WriteEvent(1, value);
    }
}
