using System.Security.Cryptography;
using System.Text;

namespace SentinelX.Agent;

internal static class RecordProtection
{
    internal static byte[] Seal(string eventId, byte[] plaintext)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var associated = Encoding.UTF8.GetBytes(eventId);
            var wrapped = ProtectedData.Protect(key, associated, DataProtectionScope.CurrentUser);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var tag = new byte[16];
            var ciphertext = new byte[plaintext.Length];
            using var cipher = new AesGcm(key, tag.Length);
            cipher.Encrypt(nonce, plaintext, ciphertext, tag, associated);
            // The versioned spool schema supplies the key length prefix and fixed nonce/tag sizes.
            var header = new byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(header, wrapped.Length);
            return [.. header, .. wrapped, .. nonce, .. tag, .. ciphertext];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal static byte[] Open(string eventId, byte[] record)
    {
        if (record.Length < 33 || record.Length > 64 * 1024)
            throw new InvalidDataException("Encrypted record length is invalid.");
        var wrappedLength = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(record);
        if (wrappedLength <= 0 || wrappedLength > record.Length - 33)
            throw new InvalidDataException("Encrypted record header is invalid.");
        var associated = Encoding.UTF8.GetBytes(eventId);
        var key = ProtectedData.Unprotect(record.AsSpan(4, wrappedLength).ToArray(), associated,
            DataProtectionScope.CurrentUser);
        try
        {
            var offset = 4 + wrappedLength;
            var plaintext = new byte[record.Length - offset - 28];
            using var cipher = new AesGcm(key, 16);
            cipher.Decrypt(record.AsSpan(offset, 12), record.AsSpan(offset + 28),
                record.AsSpan(offset + 12, 16), plaintext, associated);
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
