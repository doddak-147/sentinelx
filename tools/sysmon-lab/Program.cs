using System.Globalization;
using System.Diagnostics.Tracing;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

if (args is not [var action, var directory, var portText] ||
    action is not ("file" or "connect" or "both") ||
    !int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1024 or > 65535)
{
    Console.Error.WriteLine("Usage: SentinelX.Fixture file|connect|both EXISTING_FIXTURE_DIRECTORY LOOPBACK_PORT");
    return 2;
}

var started = DateTime.UtcNow;
using var marker = new FixtureMarker();
marker.Started(action switch { "file" => 1, "connect" => 2, _ => 3 });
string? fixtureName = null;
if (action is "file" or "both")
{
    var fixtureRoot = new DirectoryInfo(directory);
    if (!fixtureRoot.Exists || fixtureRoot.Name != "FixtureData" ||
        (fixtureRoot.Attributes & FileAttributes.ReparsePoint) != 0)
        throw new ArgumentException("File output requires an existing FixtureData directory.");
    fixtureName = $"sx-fixture-{Guid.NewGuid():N}.txt";
    using var output = new FileStream(Path.Combine(fixtureRoot.FullName, fixtureName), FileMode.CreateNew, FileAccess.Write);
    output.Write("SentinelX lab fixture\n"u8);
}

if (action is "connect" or "both")
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    using var client = new TcpClient(AddressFamily.InterNetwork);
    await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
    await client.GetStream().WriteAsync("SentinelX lab fixture\n"u8.ToArray(), timeout.Token);
}

Console.WriteLine(JsonSerializer.Serialize(new
{
    action, pid = Environment.ProcessId, started_utc = started, completed_utc = DateTime.UtcNow,
    file = fixtureName, port = action == "file" ? (int?)null : port
}));
return 0;

[EventSource(Name = "SentinelX-Observation-Fixture", Guid = "a546de89-5aa8-4b07-b207-36899ce24412")]
internal sealed class FixtureMarker : EventSource
{
    [Event(1)]
    public void Started(int action) => WriteEvent(1, action);
}
