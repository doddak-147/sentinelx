using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;
using SentinelX.LabTransport;

namespace SentinelX.Agent;

internal static class FileIntegrity
{
    private const int MaxFileBytes = 16 * 1024 * 1024;
    private const int MaxTotalBytes = 128 * 1024 * 1024;
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
    };

    private sealed record Sample(string Path, string Status, string? Sha256 = null, string? AclSha256 = null,
        string? FileId = null, long? Size = null, string? LastWrite = null);
    private sealed record Baseline(int Version, string Root, string CreatedAt, Sample[] Samples);
    private sealed record SignedBaseline(Baseline Baseline, string Signature);

    internal static async Task Create(string root, string allowlist, string keyFile, string output)
    {
        var approved = Root(root);
        var destination = Path.GetFullPath(output);
        _ = Root(Path.GetDirectoryName(destination) ?? throw new InvalidDataException("Baseline requires a local parent directory."));
        _ = Normalize(Path.GetFileName(destination));
        if (Inside(approved, destination))
            throw new InvalidDataException("Put the signed baseline outside the observed root.");
        using var selection = LabBatch.ReadStrict(await ReadFile(allowlist, 64 * 1024));
        var paths = selection.RootElement.Deserialize<string[]>() ?? throw new InvalidDataException("Invalid allowlist.");
        var samples = Capture(approved, paths);
        if (samples.Any(sample => sample.Status is not ("present" or "missing")))
            throw new InvalidDataException("Baseline requires readable or explicitly missing allowlisted files.");

        var baseline = new Baseline(1, approved, DateTime.UtcNow.ToString("O"), samples);
        using var key = ECDsa.Create();
        var pem = await ReadFile(keyFile, 4096);
        try
        {
            key.ImportFromPem(new UTF8Encoding(false, true).GetString(pem));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pem);
        }
        if (key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            throw new InvalidDataException("Baseline requires a P-256 signing key.");
        var signature = key.SignData(SigningInput(baseline), HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var signed = JsonSerializer.SerializeToUtf8Bytes(new SignedBaseline(baseline, Convert.ToBase64String(signature)), Json);
        using var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        file.Write(signed);
        file.Flush(flushToDisk: true);
        Console.WriteLine(JsonSerializer.Serialize(new { version = 1, files = samples.Length }));
    }

    internal static async Task Compare(string root, string encodedBaseline, string publicKey)
    {
        var approved = Root(root);
        using var document = LabBatch.ReadStrict(await ReadFile(encodedBaseline, 256 * 1024));
        var signed = document.RootElement.Deserialize<SignedBaseline>(Json) ??
            throw new InvalidDataException("Invalid signed baseline.");
        var point = await ReadFile(publicKey, 65);
        if (point.Length != 65 || point[0] != 4 || signed.Baseline is null || signed.Baseline.Samples is null)
            throw new InvalidDataException("Invalid baseline or trusted key.");
        var signature = Convert.FromBase64String(signed.Signature);
        using var key = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = point[1..33], Y = point[33..] }
        });
        if (signature.Length != 64 || !key.VerifyData(SigningInput(signed.Baseline), signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("Baseline signature is invalid.");
        if (signed.Baseline.Version != 1 || !string.Equals(signed.Baseline.Root, approved, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Baseline scope or version does not match this scan.");

        var expected = signed.Baseline.Samples.ToDictionary(sample => sample.Path, StringComparer.OrdinalIgnoreCase);
        var actual = Capture(approved, expected.Keys);
        var changes = actual.Select(current => Difference(expected[current.Path], current)).ToArray();
        var verdict = changes.Any(change => change.Status is "changed" or "created" or "deleted") ? "fail" :
            changes.Any(change => change.Status == "unknown") ? "unknown" : "pass";
        Console.WriteLine(JsonSerializer.Serialize(new { verdict, records = changes }, Json));
    }

    private static byte[] SigningInput(Baseline baseline) =>
        [.. "SX/FILE-BASELINE/v1\0"u8, .. LabBatch.Canonical(JsonSerializer.SerializeToElement(baseline, Json))];

    private sealed record Change(string Path, string Status, string Observed, string[] Differences);
    private static Change Difference(Sample before, Sample after)
    {
        if (after.Status is not ("present" or "missing"))
            return new Change(after.Path, "unknown", after.Status, []);
        if (before.Status != after.Status)
            return new Change(after.Path, after.Status == "missing" ? "deleted" : "created", after.Status, []);
        var fields = new List<string>();
        if (before.Sha256 != after.Sha256) fields.Add("content");
        if (before.AclSha256 != after.AclSha256) fields.Add("acl");
        if (before.FileId != after.FileId) fields.Add("file-id");
        if (before.LastWrite != after.LastWrite) fields.Add("last-write");
        return new Change(after.Path, fields.Count == 0 ? "unchanged" : "changed", after.Status, [.. fields]);
    }

    private static async Task<byte[]> ReadFile(string path, int limit)
    {
        using var file = File.OpenRead(path);
        return await LabBatch.ReadBoundedAsync(file, limit, CancellationToken.None);
    }

    private static string Root(string root)
    {
        if (!Path.IsPathFullyQualified(root) || root.Length < 3 || !char.IsAsciiLetter(root[0]) ||
            root[1] != ':' || root[2] is not ('\\' or '/'))
            throw new InvalidDataException("Use an absolute path on a local Windows drive.");
        var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        var drive = Path.GetPathRoot(path)!;
        if (new DriveInfo(drive).DriveType != DriveType.Fixed || new DriveInfo(drive).DriveFormat != "NTFS")
            throw new InvalidDataException("The observed root must be on a fixed NTFS volume.");
        var current = new DirectoryInfo(path);
        while (current is not null)
        {
            if (!current.Exists || (current.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("The observed root must exist without reparse components.");
            current = current.Parent;
        }
        return path;
    }

    private static Sample[] Capture(string root, IEnumerable<string> requested)
    {
        var paths = requested.Take(257).ToArray();
        if (paths.Length is < 1 or > 256)
            throw new InvalidDataException("Allowlist must specify one to 256 paths.");
        var normalized = paths.Select(Normalize).Order(StringComparer.OrdinalIgnoreCase).ToArray();
        if (normalized.Distinct(StringComparer.OrdinalIgnoreCase).Count() != normalized.Length)
            throw new InvalidDataException("Duplicate allowlisted path.");
        long budget = MaxTotalBytes;
        var result = new List<Sample>();
        foreach (var relative in normalized)
            result.Add(ReadSample(root, relative, ref budget));
        return [.. result];
    }

    private static string Normalize(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 260 || Path.IsPathRooted(name))
            throw new InvalidDataException("Allowlist entries must be relative file paths.");
        var parts = name.Replace('\\', '/').Split('/');
        foreach (var part in parts)
        {
            if (part.Length == 0 || part.EndsWith('.') || part.EndsWith(' ') ||
                part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                throw new InvalidDataException("Allowlist contains an unsafe path component.");
            var nameBeforeExtension = part.Split('.')[0].ToUpperInvariant();
            if (nameBeforeExtension is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
                (nameBeforeExtension.Length == 4 &&
                 (nameBeforeExtension.StartsWith("COM", StringComparison.Ordinal) ||
                  nameBeforeExtension.StartsWith("LPT", StringComparison.Ordinal)) &&
                 "0123456789¹²³".Contains(nameBeforeExtension[3])))
                throw new InvalidDataException("Device names are unavailable in the allowlist.");
        }
        return string.Join('/', parts);
    }

    private static bool Inside(string root, string path) =>
        path.Equals(root, StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(Path.TrimEndingDirectorySeparator(root) + (Path.EndsInDirectorySeparator(root) ? "" : "\\"),
            StringComparison.OrdinalIgnoreCase);

    private static Sample ReadSample(string root, string relative, ref long budget)
    {
        var path = root;
        try
        {
            foreach (var component in relative.Split('/'))
            {
                path = Path.Combine(path, component);
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                    return new Sample(relative, "reparse-point");
            }
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var resolved = FinalPath(stream.SafeFileHandle);
            if (!Inside(root, resolved) || !string.Equals(path, resolved, StringComparison.OrdinalIgnoreCase))
                return new Sample(relative, "outside-scope");
            var before = Info(stream.SafeFileHandle);
            if (before.Links != 1 || ((FileAttributes)before.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                return new Sample(relative, "unsupported-identity");
            var length = stream.Length;
            if (length > MaxFileBytes || length > budget)
                return new Sample(relative, "read-budget");
            budget -= length;
            var hash = Convert.ToHexStringLower(SHA256.HashData(stream));
            var acl = LabBatch.Digest(stream.GetAccessControl().GetSecurityDescriptorBinaryForm());
            var after = Info(stream.SafeFileHandle);
            if (before.Id != after.Id || before.WriteTicks != after.WriteTicks || before.Links != after.Links ||
                length != stream.Length)
                return new Sample(relative, "unstable");
            return new Sample(relative, "present", hash, acl, before.Id, length, before.WriteTicks.ToString(CultureInfo.InvariantCulture));
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException)
        { return new Sample(relative, "missing"); }
        catch (UnauthorizedAccessException) { return new Sample(relative, "denied"); }
        catch (Exception error) when (error is IOException or Win32Exception or InvalidDataException)
        { return new Sample(relative, "unavailable"); }
    }

    private static string FinalPath(SafeFileHandle handle)
    {
        var buffer = new StringBuilder(1024);
        var count = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 0);
        if (count == 0)
            throw new Win32Exception(Marshal.GetLastWin32Error());
        var path = buffer.ToString();
        if (count >= buffer.Capacity || !path.StartsWith(@"\\?\", StringComparison.Ordinal))
            throw new InvalidDataException("Unsupported normalized path.");
        return path[4..];
    }

    private static NativeInfo Info(SafeFileHandle handle) =>
        GetFileInformationByHandle(handle, out var info) ? info : throw new Win32Exception(Marshal.GetLastWin32Error());

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder name, uint size, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out NativeInfo info);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeInfo
    {
        internal uint Attributes;
        internal FILETIME Created, Accessed, Written;
        internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        internal readonly string Id => $"{Volume:x8}:{IndexHigh:x8}{IndexLow:x8}";
        internal readonly long WriteTicks => ((long)Written.dwHighDateTime << 32) | (uint)Written.dwLowDateTime;
    }
}
