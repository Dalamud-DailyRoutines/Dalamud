using System.Collections.Concurrent;
using System.IO.MemoryMappedFiles;
using CefSharp;
using Dalamud.Interface.WebView.Protocol;

namespace Dalamud.CEFHost;

internal sealed class DalamudLocalSchemeHandlerFactory : ISchemeHandlerFactory, IDisposable
{
    private const int STREAM_HEADER_SIZE = 16;

    internal delegate bool SurfaceIdResolver(int browserId, out string surfaceId);

    private readonly int                                                                             parentPid;
    private readonly SurfaceIdResolver                                                               resolveSurfaceId;
    private readonly Func<string, string, string, string, Task<WebViewIPC.ResourceResponseCommand?>> requestResourceAsync;
    private readonly ConcurrentDictionary<string, StreamReaderSlot>                                  streamSlots = new(StringComparer.Ordinal);
    private          bool                                                                            disposed;

    public DalamudLocalSchemeHandlerFactory
    (
        int                                                                             parentPid,
        SurfaceIdResolver                                                               resolveSurfaceId,
        Func<string, string, string, string, Task<WebViewIPC.ResourceResponseCommand?>> requestResourceAsync
    )
    {
        this.parentPid            = parentPid;
        this.resolveSurfaceId     = resolveSurfaceId;
        this.requestResourceAsync = requestResourceAsync;
    }

    public IResourceHandler Create
    (
        IBrowser browser,
        IFrame   frame,
        string   schemeName,
        IRequest request
    )
    {
        var surfaceId = this.resolveSurfaceId(browser.Identifier, out var resolved) ?
                            resolved :
                            string.Empty;
        return new LocalResourceHandler(this, surfaceId, request.Url, request.Method);
    }

    public void ReleaseStream(string effectiveKey)
    {
        if (this.streamSlots.TryRemove(effectiveKey, out var slot))
            slot.ReleaseRef();
    }

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;

        foreach (var key in this.streamSlots.Keys)
        {
            if (this.streamSlots.TryRemove(key, out var slot))
                slot.ReleaseRef();
        }
    }

    private bool TryReadStream(string effectiveKey, out byte[] payload, out long seq)
    {
        payload = [];
        seq     = 0;

        if (this.disposed || this.parentPid <= 0 || string.IsNullOrWhiteSpace(effectiveKey))
        {
            return false;
        }

        if (!this.streamSlots.TryGetValue(effectiveKey, out var slot))
        {
            var created = TryOpenSlot(this.parentPid, effectiveKey);
            if (created is null)
                return false;

            if (!this.streamSlots.TryAdd(effectiveKey, created))
            {
                created.ReleaseRef();
                if (!this.streamSlots.TryGetValue(effectiveKey, out slot))
                    return false;
            }
            else
            {
                slot = created;
            }
        }

        if (!slot.TryAddRef())
            return false;

        try
        {
            return slot.TryRead(out payload, out seq);
        }
        finally
        {
            slot.ReleaseRef();
        }
    }

    private static StreamReaderSlot? TryOpenSlot(int pid, string effectiveKey)
    {
        try
        {
            var mmf = MemoryMappedFile.OpenExisting
            (
                $"Local\\DalamudWebStream_{pid}_{effectiveKey}",
                MemoryMappedFileRights.Read
            );
            return new StreamReaderSlot(mmf);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private sealed unsafe class StreamReaderSlot
    {
        private readonly MemoryMappedFile         mmf;
        private readonly MemoryMappedViewAccessor accessor;
        private readonly byte*                    basePtr;
        private readonly int                      capacity;
        private          int                      refCount = 1;

        public StreamReaderSlot(MemoryMappedFile mmf)
        {
            this.mmf      = mmf;
            this.accessor = mmf.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read);
            this.capacity = (int)Math.Min(int.MaxValue, this.accessor.Capacity);
            byte* ptr = null;
            this.accessor.SafeMemoryMappedViewHandle.AcquirePointer(ref ptr);
            this.basePtr = ptr;
        }

        public bool TryAddRef()
        {
            while (true)
            {
                var current = Volatile.Read(ref this.refCount);
                if (current <= 0)
                    return false;

                if (Interlocked.CompareExchange(ref this.refCount, current + 1, current) == current)
                    return true;
            }
        }

        public void ReleaseRef()
        {
            if (Interlocked.Decrement(ref this.refCount) != 0)
                return;

            if (this.basePtr != null)
                this.accessor.SafeMemoryMappedViewHandle.ReleasePointer();

            this.accessor.Dispose();
            this.mmf.Dispose();
        }

        public bool TryRead(out byte[] payload, out long readSeq)
        {
            if (this.basePtr == null || this.capacity < STREAM_HEADER_SIZE)
            {
                payload = [];
                readSeq = 0;
                return false;
            }

            ref var guard = ref *(int*)this.basePtr;

            for (var attempt = 0; attempt < 8; attempt++)
            {
                var g1 = Volatile.Read(ref guard);

                if ((g1 & 1) != 0)
                {
                    Thread.SpinWait(16);
                    continue;
                }

                Thread.MemoryBarrier();
                var len = *(int*)(this.basePtr  + 4);
                var seq = *(long*)(this.basePtr + 8);

                if (len < 0 || len > this.capacity - STREAM_HEADER_SIZE)
                {
                    payload = [];
                    readSeq = 0;
                    return false;
                }

                var copy = len == 0 ?
                               [] :
                               new byte[len];
                if (len > 0)
                    new ReadOnlySpan<byte>(this.basePtr + STREAM_HEADER_SIZE, len).CopyTo(copy);

                Thread.MemoryBarrier();

                if (Volatile.Read(ref guard) == g1)
                {
                    payload = copy;
                    readSeq = seq;
                    return true;
                }
            }

            payload = [];
            readSeq = 0;
            return false;
        }
    }

    private sealed class LocalResourceHandler : ResourceHandler
    {
        private readonly DalamudLocalSchemeHandlerFactory owner;
        private readonly string                           surfaceId;
        private readonly string                           url;
        private readonly string                           method;

        public LocalResourceHandler
        (
            DalamudLocalSchemeHandlerFactory owner,
            string                           surfaceId,
            string                           url,
            string                           method
        )
        {
            this.owner     = owner;
            this.surfaceId = surfaceId;
            this.url       = url;
            this.method = string.IsNullOrWhiteSpace(method) ?
                              "GET" :
                              method;
        }

        public override CefReturnValue ProcessRequestAsync(IRequest request, ICallback callback)
        {
            _ = this.ServeAsync(callback);
            return CefReturnValue.ContinueAsync;
        }

        private async Task ServeAsync(ICallback callback)
        {
            try
            {
                if (!Uri.TryCreate(this.url, UriKind.Absolute, out var uri))
                {
                    this.SetNotFound();
                    return;
                }

                var path = uri.AbsolutePath.Trim('/');

                if (path.StartsWith("res/", StringComparison.OrdinalIgnoreCase))
                {
                    await this.ServeCustomResourceAsync(path["res/".Length..], uri.Query).ConfigureAwait(false);
                }
                else if (path.StartsWith("stream/", StringComparison.OrdinalIgnoreCase))
                {
                    this.ServeStream(path["stream/".Length..]);
                }
                else
                {
                    this.SetNotFound();
                }
            }
            catch (Exception)
            {
                this.SetNotFound();
            }
            finally
            {
                callback.Continue();
            }
        }

        private async Task ServeCustomResourceAsync(string resourcePath, string query)
        {
            if (string.IsNullOrEmpty(this.surfaceId))
            {
                this.SetNotFound();
                return;
            }

            var response = await this.owner.requestResourceAsync
                           (
                               this.surfaceId,
                               resourcePath,
                               query,
                               this.method
                           ).ConfigureAwait(false);

            if (response is null || !response.Found)
            {
                this.SetNotFound();
                return;
            }

            var bytes = string.IsNullOrEmpty(response.BodyBase64) ?
                            [] :
                            Convert.FromBase64String(response.BodyBase64);
            this.Stream = new MemoryStream(bytes, writable: false);
            this.MimeType = string.IsNullOrWhiteSpace(response.ContentType) ?
                                "application/octet-stream" :
                                response.ContentType;
            this.StatusCode = response.StatusCode > 0 ?
                                  response.StatusCode :
                                  200;
            this.StatusText = this.StatusCode == 200 ?
                                  "OK" :
                                  string.Empty;
            this.ResponseLength                         = bytes.Length;
            this.Headers["Access-Control-Allow-Origin"] = "*";
            if (!string.IsNullOrWhiteSpace(response.CacheControl))
                this.Headers["Cache-Control"] = response.CacheControl;
        }

        private void ServeStream(string keySegment)
        {
            if (!this.owner.TryReadStream(keySegment, out var payload, out var seq))
            {
                this.SetNotFound();
                return;
            }

            this.Stream                                   = new MemoryStream(payload, writable: false);
            this.MimeType                                 = "application/octet-stream";
            this.StatusCode                               = 200;
            this.StatusText                               = "OK";
            this.ResponseLength                           = payload.Length;
            this.Headers["Access-Control-Allow-Origin"]   = "*";
            this.Headers["Access-Control-Expose-Headers"] = "X-Dalamud-Seq";
            this.Headers["Cache-Control"]                 = "no-store";
            this.Headers["X-Dalamud-Seq"]                 = seq.ToString();
        }

        private void SetNotFound()
        {
            this.Stream                                 = null;
            this.StatusCode                             = 404;
            this.StatusText                             = "Not Found";
            this.ResponseLength                         = 0;
            this.Headers["Access-Control-Allow-Origin"] = "*";
        }
    }
}
