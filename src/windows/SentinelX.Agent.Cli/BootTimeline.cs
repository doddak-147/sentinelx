using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace SentinelX.Agent;

internal sealed class BootTimeline
{
    internal static readonly string Unknown = Guid.Empty.ToString("D");
    private readonly (DateTimeOffset At, string Id)[] markers;
    private readonly string fallback;

    private BootTimeline(IEnumerable<DateTimeOffset> starts, string stream, string fallback)
    {
        markers = starts.Distinct().Order().Select(at =>
        {
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(
                $"SentinelX/boot/v1/{stream}/{at.UtcTicks.ToString(CultureInfo.InvariantCulture)}"));
            return (at, new Guid(hash.AsSpan(0, 16)).ToString("D"));
        }).ToArray();
        this.fallback = fallback;
    }

    internal static BootTimeline Read(string mode, SysmonPolicy policy, string stream)
    {
        if (mode == "sysmon-xml-fixture")
            return new BootTimeline((policy.FixtureRebootsUtc ?? []).Select(text =>
                DateTimeOffset.ParseExact(text, "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal)), stream, policy.BootId);
        if (mode == "sysmon-evtx")
            return new BootTimeline([], stream, Unknown);

        try
        {
            using var reader = new EventLogReader(new EventLogQuery("System", PathType.LogName,
                "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]") { ReverseDirection = true });
            XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
            var starts = new List<DateTimeOffset>();
            for (var index = 0; index < 128; index++)
            {
                using var boot = reader.ReadEvent();
                if (boot is null)
                    break;
                var start = XElement.Parse(boot.ToXml()).Element(ns + "EventData")?.Elements(ns + "Data")
                    .FirstOrDefault(field => (string?)field.Attribute("Name") == "StartTime")?.Value;
                if (!DateTimeOffset.TryParse(start, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) ||
                    starts.Count > 0 && at >= starts[^1])
                    break; // The preceding clock interval is ambiguous.
                starts.Add(at);
            }
            return new BootTimeline(starts, stream, Unknown);
        }
        catch (Exception error) when (error is EventLogException or UnauthorizedAccessException or System.Xml.XmlException)
        {
            return new BootTimeline([], stream, Unknown);
        }
    }

    internal string At(string eventTime)
    {
        if (!SentinelX.LabTransport.LabBatch.TryParseTimestamp(eventTime, out var at))
            return Unknown;
        for (var index = markers.Length - 1; index >= 0; index--)
            if (markers[index].At <= at)
                return markers[index].Id;
        return fallback;
    }
}
