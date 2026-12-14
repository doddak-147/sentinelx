using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using SentinelX.LabTransport;

namespace SentinelX.Agent;

internal static class LabSender
{
    private static readonly JsonSerializerOptions ReceiptOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };

    internal static async Task Send(Spool spool, string endpoint, string rootFile, string certFile, string keyFile,
        bool commitOnly, int drainSeconds = 0, bool heartbeat = false, bool watch = false)
    {
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var receiver) || receiver.Scheme != "https" ||
            receiver.Host != "127.0.0.1" || receiver.IsDefaultPort || receiver.AbsolutePath != "/" ||
            receiver.UserInfo.Length != 0 || receiver.Query.Length != 0 || receiver.Fragment.Length != 0)
            throw new ArgumentException("Lab endpoint must be https://127.0.0.1:<port>/.");

        var pending = commitOnly || heartbeat || drainSeconds > 0 ? [] : spool.Peek();
        var keys = commitOnly ? spool.PeekCommitKeys() : pending.Select(record => new LabReceiptQuery(record.Id, record.Digest)).ToArray();
        if (keys.Count == 0 && !heartbeat && drainSeconds == 0)
        {
            WriteResult(0, 0, 0);
            return;
        }

        using var root = X509Certificate2.CreateFromPem(File.ReadAllText(rootFile));
        using var identity = LabTls.LoadPemIdentity(certFile, keyFile);
        if (!LabTls.VerifyLeaf(identity, root, LabTls.ClientAuth))
            throw new InvalidDataException("Client identity must be a current clientAuth leaf from the lab root.");
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = LabTls.Protocols,
                CertificateChainPolicy = LabTls.ChainPolicy(root, LabTls.ServerAuth),
                ClientCertificates = new X509CertificateCollection { identity },
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                    errors == SslPolicyErrors.None && cert is X509Certificate2 leaf &&
                    LabTls.VerifyLeaf(leaf, root, LabTls.ServerAuth)
            },
            ConnectTimeout = TimeSpan.FromSeconds(3),
            MaxResponseHeadersLength = 16
        };
        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        if (heartbeat)
        {
            do
            {
                try
                {
                    using var attempt = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    using var reply = await Post(client, receiver, LabBatch.HeartbeatRoute, LabBatch.JsonMediaType,
                        JsonSerializer.SerializeToUtf8Bytes(spool.Heartbeat()), attempt.Token);
                    reply.EnsureSuccessStatusCode();
                    Console.WriteLine("{\"heartbeat\":\"accepted\"}");
                }
                catch (HttpRequestException error) when (watch &&
                    (error.HttpRequestError == HttpRequestError.ConnectionError ||
                     error.StatusCode is { } status && Transient(status)))
                {
                    Console.Error.WriteLine("Heartbeat unavailable.");
                }
                catch (OperationCanceledException) when (watch) { Console.Error.WriteLine("Heartbeat timeout."); }
                if (watch)
                    await Task.Delay(TimeSpan.FromSeconds(10));
            } while (watch);
            return;
        }
        if (drainSeconds > 0)
        {
            using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(drainSeconds));
            await Drain(spool, client, receiver, lifetime.Token);
            return;
        }
        if (commitOnly)
        {
            await ReadCommits(spool, client, receiver, keys, required: true);
            return;
        }

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var response = await Post(client, receiver, LabBatch.Route, LabBatch.MediaType, Encode(pending), deadline.Token);
        if (Transient(response.StatusCode))
        {
            var status = response.StatusCode;
            response.Dispose();
            await ReadCommits(spool, client, receiver, keys, required: false);
            throw new HttpRequestException($"Batch publish failed with HTTP {(int)status}.", null, status);
        }
        response.EnsureSuccessStatusCode();
        await ApplyResponse(spool, response, keys, commitOnly: false, deadline.Token);
    }

    private static bool Transient(HttpStatusCode status) =>
        status is HttpStatusCode.ServiceUnavailable or HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests;

    private static byte[] Encode(IReadOnlyList<LabEvent> pending)
    {
        using var batch = new MemoryStream();
        foreach (var record in pending)
        {
            batch.Write(record.Bytes);
            batch.WriteByte((byte)'\n');
        }
        return batch.ToArray();
    }

    private static async Task Drain(Spool spool, HttpClient client, Uri receiver, CancellationToken token)
    {
        var confirmed = 0;
        var retries = 0;
        var failures = 0;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            var batch = spool.Peek();
            if (batch.Count == 0)
                break;
            var keys = batch.Select(item => new LabReceiptQuery(item.Id, item.Digest)).ToArray();
            var before = confirmed;
            var retryAfter = TimeSpan.Zero;
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
            attempt.CancelAfter(TimeSpan.FromSeconds(10));
            try
            {
                using var response = await Post(client, receiver, LabBatch.Route, LabBatch.MediaType, Encode(batch), attempt.Token);
                if (Transient(response.StatusCode))
                {
                    retryAfter = response.Headers.RetryAfter?.Delta ?? TimeSpan.Zero;
                }
                else
                {
                    response.EnsureSuccessStatusCode();
                    confirmed += await ApplyResponse(spool, response, keys, false, attempt.Token, draining: true);
                }
                // Query only the submitted identifiers, even if capture appended records during the POST.
                if (confirmed - before < keys.Length)
                {
                    using var check = await Post(client, receiver, LabBatch.CommitRoute, LabBatch.JsonMediaType,
                        JsonSerializer.SerializeToUtf8Bytes(new LabReceiptQueries(keys)), attempt.Token);
                    if (!Transient(check.StatusCode))
                    {
                        check.EnsureSuccessStatusCode();
                        confirmed += await ApplyResponse(spool, check, keys, true, attempt.Token, draining: true);
                    }
                }
            }
            catch (HttpRequestException error) when (error.HttpRequestError is HttpRequestError.ConnectionError
                or HttpRequestError.ResponseEnded or HttpRequestError.NameResolutionError) { }
            catch (HttpIOException error) when (error.HttpRequestError == HttpRequestError.ResponseEnded) { }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            catch (SqliteException error) when (error.SqliteErrorCode is 5 or 6)
            {
                // The capture writer won the lock. A rolled-back receipt can be reconciled on the next POST.
                retryAfter = TimeSpan.FromMilliseconds(100);
            }

            if (confirmed > before)
            {
                failures = 0;
                if (retryAfter <= TimeSpan.Zero)
                    continue;
            }
            retries++;
            var ceiling = Math.Min(5000, 100 << Math.Min(failures++, 6));
            var delay = Math.Max(retryAfter.TotalMilliseconds, Random.Shared.Next(ceiling / 2, ceiling + 1));
            await Task.Delay(TimeSpan.FromMilliseconds(Math.Min(delay, 3_600_000)), token);
        }
        Console.WriteLine(JsonSerializer.Serialize(new { confirmed, retries, pending_bytes = spool.ReadState().PendingBytes }));
    }

    private static async Task ReadCommits(Spool spool, HttpClient client, Uri receiver, IReadOnlyList<LabReceiptQuery> keys, bool required)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        var body = JsonSerializer.SerializeToUtf8Bytes(new LabReceiptQueries(keys));
        using var response = await Post(client, receiver, LabBatch.CommitRoute, LabBatch.JsonMediaType, body, deadline.Token);
        if (!response.IsSuccessStatusCode && !required)
            return;
        response.EnsureSuccessStatusCode();
        await ApplyResponse(spool, response, keys, commitOnly: true, deadline.Token);
    }

    private static async Task<HttpResponseMessage> Post(HttpClient client, Uri receiver, string route, string mediaType,
        byte[] body, CancellationToken token)
    {
        using var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(receiver, route)) { Content = content };
        return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
    }

    private static async Task<int> ApplyResponse(Spool spool, HttpResponseMessage response, IReadOnlyList<LabReceiptQuery> keys,
        bool commitOnly, CancellationToken token, bool draining = false)
    {
        if (response.Content.Headers.ContentType?.MediaType != LabBatch.JsonMediaType)
            throw new InvalidDataException("Unexpected receipt content type.");

        using var body = await response.Content.ReadAsStreamAsync(token);
        var bytes = await LabBatch.ReadBoundedAsync(body, 192 * 1024, token);
        using var json = LabBatch.ReadStrict(bytes);
        var receipts = json.RootElement.Deserialize<LabReceiptBatch>(ReceiptOptions)?.Receipts ??
            throw new InvalidDataException("Receipt list is missing.");
        ValidateReceipts(keys, receipts, commitOnly);
        var applied = spool.ApplyReceipts(receipts.Where(r => LabBatch.IsCommitted(r.Status)).ToArray());
        if (draining)
        {
            if (receipts.Any(r => r.Status is LabBatch.Quarantined or LabBatch.Conflict))
                throw new InvalidDataException("Drain paused for a quarantined or conflicting record. Encrypted data retained.");
            return applied;
        }
        WriteResult(keys.Count, applied, receipts.Count(r => r.Status == LabBatch.Duplicate),
            receipts.Count(r => r.Status is LabBatch.BrokerAccepted or LabBatch.BrokerDuplicate),
            receipts.Count(r => r.Status == LabBatch.Quarantined), receipts.Count(r => r.Status == LabBatch.Conflict),
            receipts.Count(r => r.Status == LabBatch.PendingCommit));
        return applied;
    }

    private static void ValidateReceipts(IReadOnlyList<LabReceiptQuery> pending, IReadOnlyList<LabReceipt> receipts, bool commitOnly)
    {
        var expected = pending.ToDictionary(record => record.EventId, record => record.Digest, StringComparer.Ordinal);
        foreach (var receipt in receipts)
        {
            if (receipt is null || string.IsNullOrEmpty(receipt.EventId) ||
                !ValidStatus(receipt.Status, commitOnly) ||
                !expected.Remove(receipt.EventId, out var digest) || digest != receipt.Digest)
                throw new InvalidDataException("Receipt does not match the sent batch.");
        }
        if (expected.Count != 0)
            throw new InvalidDataException("Receipts do not cover the complete sent batch.");
    }

    private static bool ValidStatus(string status, bool commitOnly) =>
        status is LabBatch.Committed or LabBatch.Duplicate or LabBatch.Quarantined or LabBatch.Conflict ||
        (commitOnly ? status == LabBatch.PendingCommit : status is LabBatch.BrokerAccepted or LabBatch.BrokerDuplicate);

    private static void WriteResult(int submitted, int confirmed, int duplicate, int brokerPending = 0,
        int quarantined = 0, int conflicts = 0, int notCommitted = 0)
    {
        var result = new Dictionary<string, int> { ["submitted"] = submitted, ["confirmed"] = confirmed, ["duplicate"] = duplicate };
        if (brokerPending > 0)
            result.Add("broker_pending", brokerPending);
        if (quarantined > 0)
            result.Add("quarantined", quarantined);
        if (conflicts > 0)
            result.Add("conflicts", conflicts);
        if (notCommitted > 0)
            result.Add("not_committed", notCommitted);
        Console.WriteLine(JsonSerializer.Serialize(result));
    }
}
