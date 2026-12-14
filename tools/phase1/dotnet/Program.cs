using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.Webpki.JsonCanonicalizer;

const int MaxInputBytes = 1024 * 1024;

try
{
    switch (args)
    {
        case ["jcs", var input, var output]:
            var text = new UTF8Encoding(false, true).GetString(ReadBounded(input, MaxInputBytes));
            using (var document = JsonDocument.Parse(text))
                CheckCanonicalInput(document.RootElement);
            File.WriteAllBytes(output, new JsonCanonicalizer(text).GetEncodedUTF8());
            break;

        case ["sign-vector", var input, var publicKey, var signature]:
            using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                var point = key.ExportParameters(false).Q;
                File.WriteAllBytes(publicKey, [4, .. point.X!, .. point.Y!]);
                File.WriteAllBytes(signature, key.SignData(SigningInput(input), HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            }
            break;

        case ["verify-vector", var input, var publicKey, var signature]:
            var encoded = ReadBounded(publicKey, 65);
            var signed = ReadBounded(signature, 64);
            if (encoded.Length != 65 || encoded[0] != 4 || signed.Length != 64)
                throw new InvalidDataException("Invalid vector key or signature format.");
            using (var key = ECDsa.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = encoded[1..33], Y = encoded[33..] }
            }))
            {
                if (!key.VerifyData(SigningInput(input), signed, HashAlgorithmName.SHA256,
                        DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                    return 1;
            }
            Console.WriteLine("signature=valid");
            break;

        case ["windows"] when OperatingSystem.IsWindows():
            await WindowsProbe.Run();
            break;
        case ["fixture-etw"] when OperatingSystem.IsWindows():
            return await WindowsProbe.ObserveLaunches();

        default:
            Console.Error.WriteLine("Commands: jcs INPUT OUTPUT | sign-vector INPUT PUBLIC_KEY SIGNATURE | verify-vector INPUT PUBLIC_KEY SIGNATURE | windows | fixture-etw");
            return 2;
    }

    return 0;
}
catch (Exception error) when (error is IOException or InvalidDataException or ArgumentException or InvalidOperationException
                                  or FormatException or JsonException or CryptographicException)
{
    Console.Error.WriteLine(error.Message);
    return 2;
}

static byte[] ReadBounded(string path, int limit)
{
    using var stream = File.OpenRead(path);
    if (stream.Length > limit)
        throw new InvalidDataException("Vector exceeds the input size limit.");

    var bytes = new byte[(int)stream.Length];
    stream.ReadExactly(bytes);
    if (stream.ReadByte() != -1)
        throw new InvalidDataException("Vector changed while it was being read.");
    return bytes;
}

static byte[] SigningInput(string path)
{
    // Both vector tools receive the JCS bytes as a separate, inspectable artifact.
    return [.. "SX/MANIFEST/v1\0"u8, .. ReadBounded(path, MaxInputBytes)];
}

static void CheckCanonicalInput(JsonElement node)
{
    switch (node.ValueKind)
    {
        case JsonValueKind.Object:
            var keys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in node.EnumerateObject())
            {
                if (!keys.Add(property.Name))
                    throw new InvalidDataException("Duplicate JSON key.");
                CheckCanonicalInput(property.Value);
            }
            break;
        case JsonValueKind.Array:
            foreach (var item in node.EnumerateArray())
                CheckCanonicalInput(item);
            break;
        case JsonValueKind.String:
            _ = node.GetString();
            break;
        case JsonValueKind.Number:
            if (!node.TryGetInt64(out var number) || number is < -9007199254740991 or > 9007199254740991)
                throw new InvalidDataException("Use a safe JSON integer or a decimal string.");
            break;
    }
}
