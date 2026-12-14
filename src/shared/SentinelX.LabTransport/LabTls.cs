using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SentinelX.LabTransport;

public static class LabTls
{
    public const string ServerAuth = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuth = "1.3.6.1.5.5.7.3.2";
    public const SslProtocols Protocols = SslProtocols.Tls12 | SslProtocols.Tls13;

    public static X509ChainPolicy ChainPolicy(X509Certificate2 root, string purpose)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true
        };
        policy.CustomTrustStore.Add(root);
        policy.ApplicationPolicy.Add(new Oid(purpose));
        return policy;
    }

    public static bool VerifyLeaf(X509Certificate2 leaf, X509Certificate2 root, string purpose)
        => VerifyLeaf(leaf, root, purpose, out _);

    public static bool VerifyLeaf(X509Certificate2 leaf, X509Certificate2 root, string purpose,
        out (DateTime FromUtc, DateTime ThroughUtc) validity)
    {
        validity = default;
        if (leaf.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault() is not { CertificateAuthority: false } ||
            leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault() is not { } eku ||
            !eku.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == purpose))
            return false;
        using var chain = new X509Chain { ChainPolicy = ChainPolicy(root, purpose) };
        if (!chain.Build(leaf))
            return false;
        var from = DateTime.MinValue;
        var through = DateTime.MaxValue;
        foreach (var item in chain.ChainElements)
        {
            var lower = item.Certificate.NotBefore.ToUniversalTime();
            var upper = item.Certificate.NotAfter.ToUniversalTime();
            if (lower > from)
                from = lower;
            if (upper < through)
                through = upper;
        }
        validity = (from, through);
        return true;
    }

    public static X509Certificate2 LoadPemIdentity(string cert, string key)
    {
        using var pem = X509Certificate2.CreateFromPemFile(cert, key);
        // Windows Schannel requires a key it can reopen by handle. Dispose the temporary imported key
        // with the certificate. Never add the leaf or root to a system trust store.
        if (OperatingSystem.IsWindows())
        {
            var bundle = pem.Export(X509ContentType.Pkcs12);
            try
            {
                return X509CertificateLoader.LoadPkcs12(bundle, null, X509KeyStorageFlags.UserKeySet);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bundle);
            }
        }
        return X509Certificate2.CreateFromPemFile(cert, key);
    }
}
