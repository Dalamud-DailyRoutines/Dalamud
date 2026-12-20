using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Plugin.Internal;
using Xunit;

namespace Dalamud.Test.Plugin;

public class PluginDownloaderTests : IDisposable
{
    private readonly string tempDir;

    public PluginDownloaderTests()
    {
        this.tempDir = Path.Combine(Path.GetTempPath(), $"dalamud-dl-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(this.tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(this.tempDir))
                Directory.Delete(this.tempDir, recursive: true);
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    [Fact]
    public async Task DownloadToFileAsync_WithContentLength_ReportsProgressAndWritesExactBytes()
    {
        var payload = new byte[150_000];
        new Random(42).NextBytes(payload);

        var handler = new StubHttpMessageHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new ChunkedMemoryStream(payload, chunkSize: 32_768)),
            };
            response.Content.Headers.ContentLength = payload.Length;
            return Task.FromResult(response);
        });

        using var client = new HttpClient(handler);
        var downloader = new PluginDownloader(client, TimeSpan.FromSeconds(5));
        var partPath = Path.Combine(this.tempDir, "with-length.zip.part");

        var reports = new List<DownloadProgress>();
        var progress = new SyncProgress<DownloadProgress>(reports.Add);

        await downloader.DownloadToFileAsync("https://example.invalid/plugin.zip", partPath, progress, TestContext.Current.CancellationToken);

        Assert.True(File.Exists(partPath));
        Assert.Equal(payload, await File.ReadAllBytesAsync(partPath, TestContext.Current.CancellationToken));
        Assert.NotEmpty(reports);
        Assert.All(reports, r => Assert.Equal(payload.Length, r.TotalBytes));
        Assert.Equal(payload.Length, reports[^1].BytesReceived);
        Assert.Equal(1.0f, reports[^1].Fraction);
    }

    [Fact]
    public async Task DownloadToFileAsync_WithoutContentLength_ReportsNullTotalBytes()
    {
        var payload = new byte[90_000];
        new Random(7).NextBytes(payload);

        var handler = new StubHttpMessageHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new ChunkedMemoryStream(payload, chunkSize: 20_000)),
            };
            response.Content.Headers.ContentLength = null;
            return Task.FromResult(response);
        });

        using var client = new HttpClient(handler);
        var downloader = new PluginDownloader(client, TimeSpan.FromSeconds(5));
        var partPath = Path.Combine(this.tempDir, "no-length.zip.part");

        var reports = new List<DownloadProgress>();
        var progress = new SyncProgress<DownloadProgress>(reports.Add);

        await downloader.DownloadToFileAsync("https://example.invalid/plugin.zip", partPath, progress, TestContext.Current.CancellationToken);

        Assert.True(File.Exists(partPath));
        Assert.Equal(payload, await File.ReadAllBytesAsync(partPath, TestContext.Current.CancellationToken));
        Assert.NotEmpty(reports);
        Assert.All(reports, r =>
        {
            Assert.Null(r.TotalBytes);
            Assert.Null(r.Fraction);
        });
        Assert.Equal(payload.Length, reports[^1].BytesReceived);
    }

    [Fact]
    public async Task DownloadToFileAsync_Http404_MapsToHttpNotFoundAndDeletesPartFile()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound) { ReasonPhrase = "Not Found" }));

        using var client = new HttpClient(handler);
        var downloader = new PluginDownloader(client, TimeSpan.FromSeconds(5));
        var partPath = Path.Combine(this.tempDir, "missing.zip.part");

        var ex = await Assert.ThrowsAsync<HttpRequestException>(() =>
            downloader.DownloadToFileAsync("https://example.invalid/missing.zip", partPath, null, TestContext.Current.CancellationToken));

        Assert.Equal(HttpStatusCode.NotFound, ex.StatusCode);
        Assert.False(File.Exists(partPath));

        var (category, _) = PluginDownloader.ClassifyException(ex);
        Assert.Equal(PluginErrorCategory.HttpNotFound, category);
    }

    [Fact]
    public async Task DownloadToFileAsync_WhenCanceled_DeletesPartialFile()
    {
        var firstChunkWritten = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cts = new CancellationTokenSource();

        var payload = new byte[100_000];
        new Random(99).NextBytes(payload);

        var handler = new StubHttpMessageHandler((_, _) =>
        {
            var stream = new ChunkedMemoryStream(payload, chunkSize: 16_384, onAfterRead: readIndex =>
            {
                if (readIndex == 1)
                {
                    firstChunkWritten.TrySetResult();
                    return Task.Delay(Timeout.Infinite, cts.Token);
                }

                return Task.CompletedTask;
            });

            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(stream),
            };
            response.Content.Headers.ContentLength = payload.Length;
            return Task.FromResult(response);
        });

        using var client = new HttpClient(handler);
        var downloader = new PluginDownloader(client, TimeSpan.FromSeconds(5));
        var partPath = Path.Combine(this.tempDir, "canceled.zip.part");

        var downloadTask = downloader.DownloadToFileAsync("https://example.invalid/slow.zip", partPath, null, cts.Token);
        await firstChunkWritten.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => downloadTask);
        Assert.False(File.Exists(partPath));
    }

    [Fact]
    public async Task DownloadToFileAsync_OnIdleTimeout_ThrowsTimeoutExceptionAndMapsToNetworkTimeout()
    {
        var payload = new byte[8192];
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            var stream = new ChunkedMemoryStream(payload, chunkSize: 4096, onAfterRead: async (readIndex, ct) =>
            {
                if (readIndex == 1)
                    await Task.Delay(TimeSpan.FromSeconds(10), ct);
            });

            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(stream),
            };
            response.Content.Headers.ContentLength = payload.Length;
            return Task.FromResult(response);
        });

        using var client = new HttpClient(handler);
        var downloader = new PluginDownloader(client, TimeSpan.FromMilliseconds(150));
        var partPath = Path.Combine(this.tempDir, "timeout.zip.part");

        var ex = await Assert.ThrowsAsync<TimeoutException>(() =>
            downloader.DownloadToFileAsync("https://example.invalid/stall.zip", partPath, null, TestContext.Current.CancellationToken));

        Assert.False(File.Exists(partPath));

        var (category, _) = PluginDownloader.ClassifyException(ex);
        Assert.Equal(PluginErrorCategory.NetworkTimeout, category);
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => responder(request, cancellationToken);
    }

    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private sealed class ChunkedMemoryStream : Stream
    {
        private readonly byte[] data;
        private readonly int chunkSize;
        private readonly Func<int, CancellationToken, Task>? onAfterRead;
        private int position;
        private int readCount;

        public ChunkedMemoryStream(byte[] data, int chunkSize, Func<int, Task>? onAfterRead = null)
            : this(data, chunkSize, onAfterRead != null ? (idx, _) => onAfterRead(idx) : null)
        {
        }

        public ChunkedMemoryStream(byte[] data, int chunkSize, Func<int, CancellationToken, Task>? onAfterRead)
        {
            this.data = data;
            this.chunkSize = chunkSize;
            this.onAfterRead = onAfterRead;
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => this.data.Length;

        public override long Position
        {
            get => this.position;
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var readIndex = this.readCount++;
            if (this.onAfterRead != null && readIndex > 0)
                await this.onAfterRead(readIndex, cancellationToken).ConfigureAwait(false);

            var remaining = this.data.Length - this.position;
            if (remaining <= 0)
                return 0;

            var count = Math.Min(Math.Min(remaining, this.chunkSize), buffer.Length);
            this.data.AsMemory(this.position, count).CopyTo(buffer);
            this.position += count;
            return count;
        }

        public override int Read(byte[] buffer, int offset, int count)
            => this.ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).GetAwaiter().GetResult();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
