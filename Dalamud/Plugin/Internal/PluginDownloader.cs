using System.Buffers;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;

namespace Dalamud.Plugin.Internal;

/// <summary>
/// Downloads plugin archives to disk with idle-read timeouts and smoothed progress reporting.
/// </summary>
internal sealed class PluginDownloader
{
    private const int BufferSize = 64 * 1024;
    private const int ReportIntervalMs = 100;
    private const double SpeedEmaAlpha = 0.25;

    private readonly HttpClient httpClient;
    private readonly TimeSpan idleTimeout;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginDownloader"/> class.
    /// </summary>
    /// <param name="httpClient">HTTP client used for downloads.</param>
    /// <param name="idleTimeout">Optional idle timeout per read operation (defaults to 20 seconds).</param>
    public PluginDownloader(HttpClient httpClient, TimeSpan? idleTimeout = null)
    {
        this.httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        this.idleTimeout = idleTimeout is { TotalMilliseconds: > 0 } timeout
                               ? timeout
                               : TimeSpan.FromSeconds(20);
    }

    /// <summary>
    /// Classifies an exception into a <see cref="PluginErrorCategory"/> and localized message.
    /// </summary>
    /// <param name="ex">The exception to classify.</param>
    /// <returns>The error category and user-facing message.</returns>
    public static (PluginErrorCategory Category, string Message) ClassifyException(Exception ex) =>
        PluginOperationTracker.ClassifyException(ex);

    /// <summary>
    /// Downloads a plugin archive from <paramref name="url"/> to <paramref name="destinationPartFilePath"/>.
    /// Deletes the partial file if an error or cancellation occurs.
    /// </summary>
    /// <param name="url">Download URL.</param>
    /// <param name="destinationPartFilePath">Target partial file path on disk.</param>
    /// <param name="progress">Optional progress reporter.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous download.</returns>
    public async Task DownloadToFileAsync(
        string url,
        string destinationPartFilePath,
        IProgress<DownloadProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPartFilePath);

        var parentDir = Path.GetDirectoryName(destinationPartFilePath);
        if (!string.IsNullOrEmpty(parentDir))
            Directory.CreateDirectory(parentDir);

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/zip"));

            using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            idleCts.CancelAfter(this.idleTimeout);

            HttpResponseMessage response;
            try
            {
                response = await this.httpClient
                                     .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, idleCts.Token)
                                     .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException($"下载响应超时（超过 {this.idleTimeout.TotalSeconds:0.#} 秒）");
            }

            using (response)
            {
                if (!response.IsSuccessStatusCode)
                {
                    throw new HttpRequestException(
                        $"HTTP {(int)response.StatusCode} ({response.ReasonPhrase})",
                        null,
                        response.StatusCode);
                }

                var totalBytes = response.Content.Headers.ContentLength;

                System.IO.Stream responseStream;
                try
                {
                    responseStream = await response.Content
                                                   .ReadAsStreamAsync(idleCts.Token)
                                                   .ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    throw new TimeoutException($"下载响应超时（超过 {this.idleTimeout.TotalSeconds:0.#} 秒）");
                }

                await using var _ = responseStream;
                await using var fileStream = new FileStream(
                    destinationPartFilePath,
                    FileMode.Create,
                    FileAccess.Write,
                    FileShare.None,
                    BufferSize,
                    useAsync: true);

                var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
                try
                {
                    long totalRead = 0;
                    long bytesSinceReport = 0;
                    var hasSpeedSample = false;
                    var smoothedSpeed = 0.0;
                    var lastReportTimestamp = Stopwatch.GetTimestamp();

                    while (true)
                    {
                        idleCts.CancelAfter(this.idleTimeout);

                        int bytesRead;
                        try
                        {
                            bytesRead = await responseStream
                                              .ReadAsync(buffer.AsMemory(0, BufferSize), idleCts.Token)
                                              .ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                        {
                            throw new TimeoutException($"下载超时（超过 {this.idleTimeout.TotalSeconds:0.#} 秒未收到数据）");
                        }

                        if (bytesRead == 0)
                            break;

                        await fileStream
                              .WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken)
                              .ConfigureAwait(false);

                        totalRead += bytesRead;
                        bytesSinceReport += bytesRead;

                        var now = Stopwatch.GetTimestamp();
                        var elapsed = Stopwatch.GetElapsedTime(lastReportTimestamp, now);
                        if (elapsed.TotalMilliseconds >= ReportIntervalMs || bytesSinceReport >= BufferSize)
                        {
                            var elapsedSeconds = elapsed.TotalSeconds;
                            if (elapsedSeconds > 0)
                            {
                                var instantSpeed = bytesSinceReport / elapsedSeconds;
                                smoothedSpeed = hasSpeedSample
                                                    ? (SpeedEmaAlpha * instantSpeed) + ((1.0 - SpeedEmaAlpha) * smoothedSpeed)
                                                    : instantSpeed;
                                hasSpeedSample = true;
                            }

                            progress?.Report(new DownloadProgress(totalRead, totalBytes, smoothedSpeed));
                            bytesSinceReport = 0;
                            lastReportTimestamp = now;
                        }
                    }

                    await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);

                    if (bytesSinceReport > 0)
                    {
                        var elapsedSeconds = Stopwatch.GetElapsedTime(lastReportTimestamp).TotalSeconds;
                        if (elapsedSeconds > 0)
                        {
                            var instantSpeed = bytesSinceReport / elapsedSeconds;
                            smoothedSpeed = hasSpeedSample
                                                ? (SpeedEmaAlpha * instantSpeed) + ((1.0 - SpeedEmaAlpha) * smoothedSpeed)
                                                : instantSpeed;
                        }
                    }

                    progress?.Report(new DownloadProgress(totalRead, totalBytes, smoothedSpeed));
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }
            }
        }
        catch
        {
            TryDeleteFile(destinationPartFilePath);
            throw;
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Best-effort cleanup of partial downloads.
        }
    }
}
