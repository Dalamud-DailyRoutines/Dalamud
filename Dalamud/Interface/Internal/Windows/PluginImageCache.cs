using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

using Dalamud.Interface.Textures.Internal;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Networking.Http;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Storage.Assets;
using Dalamud.Utility;
using Serilog;

namespace Dalamud.Interface.Internal.Windows;

/// <summary>
/// Immutable descriptor for resolving a plugin's cached icon and screenshot resources.
/// </summary>
/// <param name="CacheKey">Cache lookup key for the resource.</param>
/// <param name="InternalName">Plugin internal name.</param>
/// <param name="IconUrl">Explicit icon URL, if any.</param>
/// <param name="ImageUrls">Explicit screenshot URLs, if any.</param>
/// <param name="Dip17Channel">DIP17 channel fallback name, if any.</param>
/// <param name="DevPluginDirectory">Dev plugin directory for loading local assets, if any.</param>
internal readonly record struct PluginImageSource(
    string CacheKey,
    string InternalName,
    string? IconUrl,
    IReadOnlyList<string>? ImageUrls,
    string? Dip17Channel,
    string? DevPluginDirectory);

/// <summary>
/// A cache for plugin icons and images.
/// </summary>
[ServiceManager.EarlyLoadedService]
internal class PluginImageCache : IInternalDisposableService
{
    /// <summary>
    /// Maximum plugin image width.
    /// </summary>
    public const int PluginImageWidth = 730;

    /// <summary>
    /// Maximum plugin image height.
    /// </summary>
    public const int PluginImageHeight = 380;

    /// <summary>
    /// Maximum plugin icon width.
    /// </summary>
    public const int PluginIconWidth = 512;

    /// <summary>
    /// Maximum plugin height.
    /// </summary>
    public const int PluginIconHeight = 512;

    private const int MaxCachedIcons = 256;
    private const int MaxCachedImageSets = 32;
    private const int MaxPluginImages = 5;
    private const int DownloadConcurrency = 8;
    private const int ShutdownTimeoutMs = 4000;
    private const ulong PendingDisposalFrameDelay = 2;
    private const ulong StaleRequestFrameThreshold = 30;
    private const string DIP17_IMAGE_URL = "https://raw.githubusercontent.com/Dalamud-DailyRoutines/PluginDistD17/main/{0}/{1}/images/{2}";

    private static readonly TimeSpan FailureRetryCooldown = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan NotFoundRetryCooldown = TimeSpan.FromSeconds(300);

    [ServiceManager.ServiceDependency]
    private readonly HappyHttpClient happyHttpClient = Service<HappyHttpClient>.Get();

    [ServiceManager.ServiceDependency]
    private readonly DalamudAssetManager dalamudAssetManager = Service<DalamudAssetManager>.Get();

    private readonly Channel<DownloadWorkItem> downloadChannel = Channel.CreateUnbounded<DownloadWorkItem>(new UnboundedChannelOptions { SingleReader = true });
    private readonly Channel<Func<Task>> loadChannel = Channel.CreateUnbounded<Func<Task>>(new UnboundedChannelOptions { SingleReader = true });
    private readonly CancellationTokenSource cancelToken = new();
    private readonly Task downloadTask;
    private readonly Task loadTask;

    private readonly object cacheLock = new();
    private readonly Dictionary<string, IconCacheEntry> iconEntries = new();
    private readonly LinkedList<string> iconLru = new();
    private readonly Dictionary<string, ImageCacheEntry> imageEntries = new();
    private readonly LinkedList<string> imageLru = new();
    private readonly ConcurrentQueue<(ulong EnqueueFrame, IDalamudTextureWrap Texture)> pendingDisposals = new();

    private long cacheGeneration;
    private bool disposed;

    [ServiceManager.ServiceConstructor]
    private PluginImageCache()
    {
        this.downloadTask = Task.Run(() => this.DownloadWorkerAsync(DownloadConcurrency));
        this.loadTask = Task.Run(() => this.LoadWorkerAsync(Math.Max(1, Environment.ProcessorCount)));
    }

    /// <summary>
    /// Gets the fallback empty texture.
    /// </summary>
    public IDalamudTextureWrap EmptyTexture =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.Empty4X4);

    /// <summary>
    /// Gets the disabled plugin icon.
    /// </summary>
    public IDalamudTextureWrap DisabledIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.DisabledIcon, this.EmptyTexture);

    /// <summary>
    /// Gets the outdated installable plugin icon.
    /// </summary>
    public IDalamudTextureWrap OutdatedInstallableIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.OutdatedInstallableIcon, this.EmptyTexture);

    /// <summary>
    /// Gets the default plugin icon.
    /// </summary>
    public IDalamudTextureWrap DefaultIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.DefaultIcon, this.EmptyTexture);

    /// <summary>
    /// Gets the plugin trouble icon overlay.
    /// </summary>
    public IDalamudTextureWrap TroubleIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.TroubleIcon, this.EmptyTexture);

    /// <summary>
    /// Gets the devPlugin icon overlay.
    /// </summary>
    public IDalamudTextureWrap DevPluginIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.DevPluginIcon, this.EmptyTexture);

    /// <summary>
    /// Gets the plugin update icon overlay.
    /// </summary>
    public IDalamudTextureWrap UpdateIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.UpdateIcon, this.EmptyTexture);

    /// <summary>
    /// Gets the plugin installed icon overlay.
    /// </summary>
    public IDalamudTextureWrap InstalledIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.InstalledIcon, this.EmptyTexture);

    /// <summary>
    /// Gets the third party plugin icon overlay.
    /// </summary>
    public IDalamudTextureWrap ThirdIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.ThirdIcon, this.EmptyTexture);

    /// <summary>
    /// Gets the installed third party plugin icon overlay.
    /// </summary>
    public IDalamudTextureWrap ThirdInstalledIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.ThirdInstalledIcon, this.EmptyTexture);

    /// <summary>
    /// Gets the core plugin icon.
    /// </summary>
    public IDalamudTextureWrap CorePluginIcon =>
        this.dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.LogoSmall, this.EmptyTexture);

    /// <inheritdoc/>
    void IInternalDisposableService.DisposeService()
    {
        lock (this.cacheLock)
        {
            if (this.disposed)
                return;

            this.disposed = true;
            this.cacheGeneration++;
        }

        this.downloadChannel.Writer.TryComplete();
        this.loadChannel.Writer.TryComplete();
        this.cancelToken.Cancel();

        var workersCompleted = false;
        try
        {
            workersCompleted = Task.WhenAll(this.downloadTask, this.loadTask).Wait(ShutdownTimeoutMs);
            if (!workersCompleted)
                Log.Error("Plugin Image download/load thread has not cancelled in time");
        }
        catch (AggregateException ex)
        {
            workersCompleted = true;
            Log.Error(ex, "Plugin image download/load worker failed during shutdown");
        }

        if (workersCompleted)
            this.cancelToken.Dispose();

        var texturesToDispose = new List<IDalamudTextureWrap>();
        lock (this.cacheLock)
        {
            foreach (var entry in this.iconEntries.Values)
            {
                if (entry.Loaded != null)
                {
                    texturesToDispose.Add(entry.Loaded.Texture);
                    entry.Loaded = null;
                }

                entry.LruNode = null;
            }

            foreach (var entry in this.imageEntries.Values)
            {
                if (entry.Textures != null)
                {
                    for (var i = 0; i < entry.Textures.Length; i++)
                    {
                        if (entry.Textures[i] != null)
                        {
                            texturesToDispose.Add(entry.Textures[i]!);
                            entry.Textures[i] = null;
                        }
                    }
                }

                entry.LruNode = null;
            }

            this.iconEntries.Clear();
            this.iconLru.Clear();
            this.imageEntries.Clear();
            this.imageLru.Clear();
        }

        while (this.pendingDisposals.TryDequeue(out var pending))
            texturesToDispose.Add(pending.Texture);

        foreach (var texture in texturesToDispose)
            texture.Dispose();
    }

    /// <summary>
    /// Clear the cache of downloaded icons and images.
    /// </summary>
    public void ClearIconCache()
    {
        var currentFrame = this.GetCurrentFrame();

        lock (this.cacheLock)
        {
            if (this.disposed)
                return;

            this.cacheGeneration++;

            foreach (var entry in this.iconEntries.Values)
            {
                if (entry.Loaded != null)
                {
                    this.pendingDisposals.Enqueue((currentFrame, entry.Loaded.Texture));
                    entry.Loaded = null;
                }

                entry.LruNode = null;
                entry.IsInFlight = false;
            }

            foreach (var entry in this.imageEntries.Values)
            {
                if (entry.Textures != null)
                {
                    for (var i = 0; i < entry.Textures.Length; i++)
                    {
                        if (entry.Textures[i] != null)
                        {
                            this.pendingDisposals.Enqueue((currentFrame, entry.Textures[i]!));
                            entry.Textures[i] = null;
                        }
                    }
                }

                entry.LruNode = null;
                entry.IsInFlight = false;
            }

            this.iconEntries.Clear();
            this.iconLru.Clear();
            this.imageEntries.Clear();
            this.imageLru.Clear();
        }
    }

    /// <summary>
    /// Dispose cached textures that have waited at least two rendered frames since eviction or clearing.
    /// </summary>
    public void ProcessPendingDisposals()
    {
        var currentFrame = this.GetCurrentFrame();

        while (this.pendingDisposals.TryPeek(out var peeked))
        {
            if (currentFrame < peeked.EnqueueFrame || currentFrame - peeked.EnqueueFrame < PendingDisposalFrameDelay)
                break;

            if (!this.pendingDisposals.TryDequeue(out var item))
                break;

            if (currentFrame < item.EnqueueFrame || currentFrame - item.EnqueueFrame < PendingDisposalFrameDelay)
            {
                this.pendingDisposals.Enqueue(item);
                break;
            }

            item.Texture.Dispose();
        }
    }

    /// <summary>
    /// Try to get the icon associated with the internal name of a plugin.
    /// Uses the name within the manifest to search.
    /// </summary>
    /// <param name="plugin">The installed plugin, if available.</param>
    /// <param name="manifest">The plugin manifest.</param>
    /// <param name="iconTexture">Cached image textures, or an empty array.</param>
    /// <param name="loadedSince">The time the icon was successfully downloaded.</param>
    /// <returns>True if an entry exists, may be null if currently downloading.</returns>
    public bool TryGetIcon(LocalPlugin? plugin, IPluginManifest manifest, out IDalamudTextureWrap? iconTexture, out DateTime? loadedSince)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        var source = new PluginImageSource(
            plugin?.EffectiveWorkingPluginId.ToString() ?? manifest.InternalName,
            manifest.InternalName,
            manifest.IconUrl,
            manifest.ImageUrls,
            manifest.Dip17Channel,
            plugin is { IsDev: true } ? plugin.DllFile.DirectoryName : null);

        return this.TryGetIcon(in source, out iconTexture, out loadedSince);
    }

    /// <summary>
    /// Try to get the icon described by <paramref name="source"/>.
    /// </summary>
    /// <param name="source">Plugin image source descriptor.</param>
    /// <param name="iconTexture">Cached icon texture, or null if not yet loaded.</param>
    /// <param name="loadedSince">The time the icon was successfully loaded.</param>
    /// <returns>True if an entry exists, may be null if currently downloading.</returns>
    public bool TryGetIcon(in PluginImageSource source, out IDalamudTextureWrap? iconTexture, out DateTime? loadedSince)
    {
        this.ProcessPendingDisposals();

        iconTexture = null;
        loadedSince = null;

        var key = source.CacheKey;
        var currentFrame = this.GetCurrentFrame();
        var now = DateTimeOffset.UtcNow;

        IconCacheEntry entry;
        long generation;

        lock (this.cacheLock)
        {
            if (this.disposed)
                return false;

            if (this.iconEntries.TryGetValue(key, out var existing))
            {
                if (existing.Loaded != null)
                {
                    existing.LastSeenFrame = currentFrame;
                    this.TouchLruLocked(this.iconLru, key, ref existing.LruNode);
                    iconTexture = existing.Loaded.Texture;
                    loadedSince = existing.Loaded.LoadedSince;
                    return true;
                }

                if (existing.IsInFlight)
                {
                    existing.LastSeenFrame = currentFrame;
                    return true;
                }

                if (existing.RetryAfterUtc is { } retryAt && now < retryAt)
                    return true;

                existing.IsInFlight = true;
                existing.RetryAfterUtc = null;
                existing.LastSeenFrame = currentFrame;
                existing.Generation = this.cacheGeneration;
                entry = existing;
                generation = existing.Generation;
            }
            else
            {
                generation = this.cacheGeneration;
                entry = new IconCacheEntry
                {
                    IsInFlight = true,
                    LastSeenFrame = currentFrame,
                    Generation = generation,
                };
                this.iconEntries[key] = entry;
            }
        }

        var capturedSource = source;
        _ = Task.Run(() => this.ProcessIconRequestAsync(key, entry, generation, capturedSource));
        return false;
    }

    /// <summary>
    /// Try to get any images associated with the internal name of a plugin.
    /// Uses the name within the manifest to search.
    /// </summary>
    /// <param name="plugin">The installed plugin, if available.</param>
    /// <param name="manifest">The plugin manifest.</param>
    /// <param name="imageTextures">Cached image textures, or an empty array.</param>
    /// <returns>True if the image array exists, may be empty if currently downloading.</returns>
    public bool TryGetImages(LocalPlugin? plugin, IPluginManifest manifest, out IDalamudTextureWrap?[] imageTextures)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        var source = new PluginImageSource(
            manifest.InternalName,
            manifest.InternalName,
            manifest.IconUrl,
            manifest.ImageUrls,
            manifest.Dip17Channel,
            plugin is { IsDev: true } ? plugin.DllFile.DirectoryName : null);

        return this.TryGetImages(in source, out imageTextures);
    }

    /// <summary>
    /// Try to get any images described by <paramref name="source"/>.
    /// </summary>
    /// <param name="source">Plugin image source descriptor.</param>
    /// <param name="imageTextures">Cached image textures, or an empty array.</param>
    /// <returns>True if the image array exists, may be empty if currently downloading.</returns>
    public bool TryGetImages(in PluginImageSource source, out IDalamudTextureWrap?[] imageTextures)
    {
        this.ProcessPendingDisposals();

        var key = source.CacheKey;
        var currentFrame = this.GetCurrentFrame();
        var now = DateTimeOffset.UtcNow;

        ImageCacheEntry entry;
        IDalamudTextureWrap?[] target;
        long generation;

        lock (this.cacheLock)
        {
            if (this.disposed)
            {
                imageTextures = [];
                return false;
            }

            if (this.imageEntries.TryGetValue(key, out var existing))
            {
                if (existing.HasAnyTexture && existing.Textures != null)
                {
                    existing.LastSeenFrame = currentFrame;
                    this.TouchLruLocked(this.imageLru, key, ref existing.LruNode);
                    imageTextures = existing.Textures;
                    return true;
                }

                if (existing.IsInFlight)
                {
                    existing.LastSeenFrame = currentFrame;
                    imageTextures = existing.Textures ?? [];
                    return true;
                }

                if (existing.RetryAfterUtc is { } retryAt && now < retryAt)
                {
                    imageTextures = [];
                    return true;
                }

                target = new IDalamudTextureWrap?[MaxPluginImages];
                existing.Textures = target;
                existing.IsInFlight = true;
                existing.RetryAfterUtc = null;
                existing.LastSeenFrame = currentFrame;
                existing.Generation = this.cacheGeneration;
                entry = existing;
                generation = existing.Generation;
            }
            else
            {
                generation = this.cacheGeneration;
                target = new IDalamudTextureWrap?[MaxPluginImages];
                entry = new ImageCacheEntry
                {
                    Textures = target,
                    IsInFlight = true,
                    LastSeenFrame = currentFrame,
                    Generation = generation,
                };
                this.imageEntries[key] = entry;
            }
        }

        imageTextures = target;
        var capturedSource = source;
        _ = Task.Run(() => this.ProcessImagesRequestAsync(key, entry, generation, target, capturedSource));
        return false;
    }

    private ulong GetCurrentFrame() =>
        Service<DalamudInterface>.GetNullable()?.FrameCount ?? 0;

    private void TouchLruLocked(LinkedList<string> lru, string key, ref LinkedListNode<string>? node)
    {
        if (node != null)
        {
            if (node.List == lru && lru.First != node)
            {
                lru.Remove(node);
                lru.AddFirst(node);
            }

            return;
        }

        node = lru.AddFirst(key);
    }

    private void EvictExcessIconsLocked(ulong currentFrame)
    {
        while (this.iconLru.Count > MaxCachedIcons && this.iconLru.Last != null)
        {
            var lastNode = this.iconLru.Last;
            var evictedKey = lastNode.Value;
            this.iconLru.RemoveLast();

            if (!this.iconEntries.TryGetValue(evictedKey, out var evicted))
                continue;

            evicted.LruNode = null;
            if (evicted.Loaded != null)
            {
                this.pendingDisposals.Enqueue((currentFrame, evicted.Loaded.Texture));
                evicted.Loaded = null;
            }

            this.iconEntries.Remove(evictedKey);
        }
    }

    private void EvictExcessImagesLocked(ulong currentFrame)
    {
        while (this.imageLru.Count > MaxCachedImageSets && this.imageLru.Last != null)
        {
            var lastNode = this.imageLru.Last;
            var evictedKey = lastNode.Value;
            this.imageLru.RemoveLast();

            if (!this.imageEntries.TryGetValue(evictedKey, out var evicted))
                continue;

            evicted.LruNode = null;
            if (evicted.Textures != null)
            {
                for (var i = 0; i < evicted.Textures.Length; i++)
                {
                    if (evicted.Textures[i] != null)
                    {
                        this.pendingDisposals.Enqueue((currentFrame, evicted.Textures[i]!));
                        evicted.Textures[i] = null;
                    }
                }
            }

            evicted.IsInFlight = false;
            evicted.Generation = -1;
            this.imageEntries.Remove(evictedKey);
        }
    }

    private bool IsIconEntryActive(string key, IconCacheEntry entry, long generation)
    {
        lock (this.cacheLock)
        {
            return !this.disposed &&
                   this.iconEntries.TryGetValue(key, out var current) &&
                   ReferenceEquals(current, entry) &&
                   current.Generation == generation;
        }
    }

    private bool IsImageEntryActive(string key, ImageCacheEntry entry, long generation)
    {
        lock (this.cacheLock)
        {
            return !this.disposed &&
                   this.imageEntries.TryGetValue(key, out var current) &&
                   ReferenceEquals(current, entry) &&
                   current.Generation == generation;
        }
    }

    private ulong GetIconLastSeenFrame(IconCacheEntry entry)
    {
        lock (this.cacheLock)
            return entry.LastSeenFrame;
    }

    private ulong GetImageLastSeenFrame(ImageCacheEntry entry)
    {
        lock (this.cacheLock)
            return entry.LastSeenFrame;
    }

    private async Task ProcessIconRequestAsync(string key, IconCacheEntry entry, long generation, PluginImageSource source)
    {
        DownloadResult<IDalamudTextureWrap?> result;
        try
        {
            result = await this.DownloadPluginIconAsync
            (
                source,
                () => this.GetIconLastSeenFrame(entry),
                () => !this.IsIconEntryActive(key, entry, generation)
            );
        }
        catch (Exception ex)
        {
            Log.Verbose(ex, $"An unexpected error occurred with the icon for {source.InternalName}");
            result = DownloadResult<IDalamudTextureWrap?>.Fail();
        }

        IDalamudTextureWrap? textureToDisposeImmediately = null;
        var currentFrame = this.GetCurrentFrame();

        lock (this.cacheLock)
        {
            var isCurrent = this.iconEntries.TryGetValue(key, out var current) &&
                            ReferenceEquals(current, entry) &&
                            current.Generation == generation;

            if (this.disposed)
            {
                textureToDisposeImmediately = result.Value;
            }
            else if (!isCurrent)
            {
                if (result.Value != null)
                    this.pendingDisposals.Enqueue((currentFrame, result.Value));
            }
            else if (result.Status == DownloadStatus.Success && result.Value != null)
            {
                if (entry.Loaded != null)
                    this.pendingDisposals.Enqueue((currentFrame, entry.Loaded.Texture));

                entry.Loaded = new LoadedIcon(result.Value, DateTime.Now);
                entry.IsInFlight = false;
                entry.RetryAfterUtc = null;
                this.TouchLruLocked(this.iconLru, key, ref entry.LruNode);
                this.EvictExcessIconsLocked(currentFrame);
            }
            else if (result.Status == DownloadStatus.Skipped)
            {
                if (result.Value != null)
                    this.pendingDisposals.Enqueue((currentFrame, result.Value));

                if (entry.Loaded == null)
                    this.iconEntries.Remove(key);
                else
                    entry.IsInFlight = false;
            }
            else
            {
                if (result.Value != null)
                    this.pendingDisposals.Enqueue((currentFrame, result.Value));

                var cooldown = result.Status == DownloadStatus.NotFound ? NotFoundRetryCooldown : FailureRetryCooldown;
                entry.IsInFlight = false;
                entry.RetryAfterUtc = DateTimeOffset.UtcNow + cooldown;
            }
        }

        textureToDisposeImmediately?.Dispose();
    }

    private async Task ProcessImagesRequestAsync
    (
        string                   key,
        ImageCacheEntry          entry,
        long                     generation,
        IDalamudTextureWrap?[]   target,
        PluginImageSource        source
    )
    {
        var outcome = DownloadStatus.Skipped;
        try
        {
            outcome = await this.DownloadPluginImagesAsync(key, entry, generation, target, source);
        }
        catch (Exception ex)
        {
            Log.Verbose(ex, $"An unexpected error occurred with the images for {source.InternalName}");
            outcome = DownloadStatus.Failed;
        }

        lock (this.cacheLock)
        {
            if (this.disposed)
                return;

            var isCurrent = this.imageEntries.TryGetValue(key, out var current) &&
                            ReferenceEquals(current, entry) &&
                            current.Generation == generation;
            if (!isCurrent)
                return;

            entry.IsInFlight = false;

            if (entry.HasAnyTexture)
            {
                entry.RetryAfterUtc = null;
                return;
            }

            if (outcome == DownloadStatus.Skipped)
            {
                this.imageEntries.Remove(key);
                return;
            }

            var cooldown = outcome == DownloadStatus.NotFound ? NotFoundRetryCooldown : FailureRetryCooldown;
            entry.RetryAfterUtc = DateTimeOffset.UtcNow + cooldown;
        }
    }

    private void StorePluginImage(string key, ImageCacheEntry entry, long generation, IDalamudTextureWrap?[] target, int index, IDalamudTextureWrap texture)
    {
        IDalamudTextureWrap? textureToDisposeImmediately = null;
        var currentFrame = this.GetCurrentFrame();

        lock (this.cacheLock)
        {
            if (this.disposed)
            {
                textureToDisposeImmediately = texture;
            }
            else if (!this.imageEntries.TryGetValue(key, out var current) ||
                     !ReferenceEquals(current, entry) ||
                     current.Generation != generation)
            {
                this.pendingDisposals.Enqueue((currentFrame, texture));
            }
            else
            {
                if (target[index] != null)
                    this.pendingDisposals.Enqueue((currentFrame, target[index]!));

                target[index] = texture;
                entry.HasAnyTexture = true;
                this.TouchLruLocked(this.imageLru, key, ref entry.LruNode);
                this.EvictExcessImagesLocked(currentFrame);
            }
        }

        textureToDisposeImmediately?.Dispose();
    }

    private async Task<IDalamudTextureWrap?> TryLoadImage
    (
        byte[]? bytes,
        string  name,
        string? loc,
        string  internalName,
        int     maxWidth,
        int     maxHeight,
        bool    requireSquare
    )
    {
        if (bytes == null || this.cancelToken.IsCancellationRequested)
            return null;

        var textureManager = await Service<TextureManager>.GetAsync();
        if (this.cancelToken.IsCancellationRequested)
            return null;

        IDalamudTextureWrap? image;

        // FIXME(goat): This is a hack around this call failing randomly in certain situations. Might be related to not being called on the main thread.
        try
        {
            image = await textureManager.CreateFromImageAsync
            (
                bytes,
                $"{nameof(PluginImageCache)}({name} for {internalName} at {loc})"
            );
        }
        catch (Exception ex)
        {
            Log.Error(ex, $"Could not load {name} for {internalName} at {loc}");
            return null;
        }

        if (image.Width > maxWidth || image.Height > maxHeight)
        {
            Log.Error($"Plugin {name} for {internalName} at {loc} was larger than the maximum allowed resolution ({image.Width}x{image.Height} > {maxWidth}x{maxHeight}).");
            image.Dispose();
            return null;
        }

        if (requireSquare && image.Height != image.Width)
        {
            Log.Error($"Plugin {name} for {internalName} at {loc} was not square.");
            image.Dispose();
            return null;
        }

        return image;
    }

    private Task<DownloadResult<T>> RunInDownloadQueue<T>
    (
        Func<CancellationToken, Task<DownloadResult<T>>> func,
        Func<ulong>                                      getLastSeenFrame,
        Func<bool>                                       isObsolete
    )
    {
        var tcs = new TaskCompletionSource<DownloadResult<T>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var workItem = new DownloadWorkItem
        (
            getLastSeenFrame,
            isObsolete,
            async () =>
            {
                if (this.cancelToken.IsCancellationRequested || isObsolete())
                {
                    tcs.TrySetResult(DownloadResult<T>.Skip());
                    return;
                }

                try
                {
                    tcs.TrySetResult(await func(this.cancelToken.Token));
                }
                catch (OperationCanceledException)
                {
                    tcs.TrySetResult(DownloadResult<T>.Skip());
                }
                catch (Exception ex)
                {
                    tcs.TrySetException(ex);
                }
            },
            () => tcs.TrySetResult(DownloadResult<T>.Skip())
        );

        if (!this.downloadChannel.Writer.TryWrite(workItem))
            tcs.TrySetResult(DownloadResult<T>.Skip());

        return tcs.Task;
    }

    private Task<T> RunInLoadQueue<T>(Func<Task<T>> func, T fallback)
    {
        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task WorkAsync()
        {
            if (Volatile.Read(ref this.disposed))
            {
                tcs.TrySetResult(fallback);
                return;
            }

            try
            {
                if (this.cancelToken.IsCancellationRequested)
                {
                    tcs.TrySetResult(fallback);
                    return;
                }

                tcs.TrySetResult(await func());
            }
            catch (ObjectDisposedException) when (Volatile.Read(ref this.disposed))
            {
                tcs.TrySetResult(fallback);
            }
            catch (OperationCanceledException)
            {
                tcs.TrySetResult(fallback);
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }

        if (!this.loadChannel.Writer.TryWrite(WorkAsync))
            tcs.TrySetResult(fallback);

        return tcs.Task;
    }

    private async Task DownloadWorkerAsync(int concurrency)
    {
        var reader = this.downloadChannel.Reader;
        var token = this.cancelToken.Token;
        var runningTasks = new List<Task>(concurrency);
        var pending = new List<(DownloadWorkItem Item, ulong SortFrame)>();

        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();

                if (pending.Count == 0)
                {
                    if (!await reader.WaitToReadAsync(token))
                        break;
                }

                while (reader.TryRead(out var incoming))
                    pending.Add((incoming, incoming.LastSeenFrame));

                if (pending.Count > 1)
                    pending.Sort((a, b) => a.SortFrame.CompareTo(b.SortFrame));

                while (pending.Count > 0)
                {
                    token.ThrowIfCancellationRequested();

                    while (runningTasks.Count >= concurrency)
                    {
                        await Task.WhenAny(runningTasks);
                        runningTasks.RemoveAll(static task => task.IsCompleted);

                        var drainedAny = false;
                        while (reader.TryRead(out var incoming))
                        {
                            pending.Add((incoming, incoming.LastSeenFrame));
                            drainedAny = true;
                        }

                        if (drainedAny && pending.Count > 1)
                            pending.Sort((a, b) => a.SortFrame.CompareTo(b.SortFrame));
                    }

                    token.ThrowIfCancellationRequested();

                    var index = pending.Count - 1;
                    var item = pending[index].Item;
                    pending.RemoveAt(index);

                    var currentFrame = this.GetCurrentFrame();
                    var lastSeenFrame = item.LastSeenFrame;
                    if (item.IsObsolete || (currentFrame > lastSeenFrame && currentFrame - lastSeenFrame > StaleRequestFrameThreshold))
                    {
                        item.Skip();
                        continue;
                    }

                    runningTasks.Add(Task.Run(item.ExecuteAsync));
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Shutdown signal.
        }
        catch (Exception ex)
        {
            Log.Error(ex, "An unhandled exception occurred in the plugin image downloader");
        }
        finally
        {
            foreach (var remaining in pending)
                remaining.Item.Skip();
            pending.Clear();

            while (reader.TryRead(out var unread))
                unread.Skip();

            if (runningTasks.Count > 0)
            {
                try
                {
                    await Task.WhenAll(runningTasks);
                }
                catch (Exception ex)
                {
                    Log.Verbose(ex, "A plugin image download task failed during shutdown");
                }
            }

            Log.Debug("Plugin image downloader has shutdown");
        }
    }

    private async Task LoadWorkerAsync(int concurrency)
    {
        var reader = this.loadChannel.Reader;
        var token = this.cancelToken.Token;
        var runningTasks = new List<Task>(concurrency);

        try
        {
            while (await reader.WaitToReadAsync(token))
            {
                while (reader.TryRead(out var func))
                {
                    token.ThrowIfCancellationRequested();

                    while (runningTasks.Count >= concurrency)
                    {
                        await Task.WhenAny(runningTasks);
                        runningTasks.RemoveAll(static task => task.IsCompleted);
                    }

                    token.ThrowIfCancellationRequested();
                    runningTasks.Add(Task.Run(func));
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Shutdown signal.
        }
        catch (Exception ex)
        {
            Log.Error(ex, "An unhandled exception occurred in the plugin image loader");
        }
        finally
        {
            while (reader.TryRead(out var unread))
                _ = unread();

            if (runningTasks.Count > 0)
            {
                try
                {
                    await Task.WhenAll(runningTasks);
                }
                catch (Exception ex)
                {
                    Log.Verbose(ex, "A plugin image load task failed during shutdown");
                }
            }

            Log.Debug("Plugin image loader has shutdown");
        }
    }

    private async Task<DownloadResult<byte[]?>> DownloadBytesAsync(string url, CancellationToken token)
    {
        using var response = await this.happyHttpClient.SharedHttpClient.GetAsync(url, token);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return DownloadResult<byte[]?>.Missing();

        response.EnsureSuccessStatusCode();
        var bytes = await response.Content.ReadAsByteArrayAsync(token);
        return DownloadResult<byte[]?>.Ok(bytes);
    }

    private async Task<DownloadResult<IDalamudTextureWrap?>> DownloadPluginIconAsync
    (
        PluginImageSource source,
        Func<ulong>       getLastSeenFrame,
        Func<bool>        isObsolete
    )
    {
        if (!string.IsNullOrEmpty(source.DevPluginDirectory))
        {
            var file = this.GetPluginIconFileInfo(source.DevPluginDirectory);

            if (file != null)
            {
                Log.Verbose($"Fetching icon for {source.InternalName} from {file.FullName}");

                var fileResult = await this.RunInDownloadQueue
                (
                    async token => DownloadResult<byte[]?>.Ok(await File.ReadAllBytesAsync(file.FullName, token)),
                    getLastSeenFrame,
                    isObsolete
                );

                if (fileResult.Status == DownloadStatus.Skipped)
                    return DownloadResult<IDalamudTextureWrap?>.Skip();

                if (fileResult.Status == DownloadStatus.Success && fileResult.Value != null)
                {
                    var fileIcon = await this.RunInLoadQueue
                    (
                        () => this.TryLoadImage
                        (
                            fileResult.Value,
                            "icon",
                            file.FullName,
                            source.InternalName,
                            PluginIconWidth,
                            PluginIconHeight,
                            true
                        ),
                        null
                    );

                    if (fileIcon != null)
                    {
                        Log.Verbose($"Plugin icon for {source.InternalName} loaded from disk");
                        return DownloadResult<IDalamudTextureWrap?>.Ok(fileIcon);
                    }
                }
            }
        }

        var url = GetPluginIconUrl(in source);

        if (url.IsNullOrEmpty())
        {
            Log.Verbose($"Plugin icon for {source.InternalName} is not available");
            return DownloadResult<IDalamudTextureWrap?>.Missing();
        }

        Log.Verbose($"Downloading icon for {source.InternalName} from {url}");

        var downloadResult = await this.RunInDownloadQueue
        (
            token => this.DownloadBytesAsync(url!, token),
            getLastSeenFrame,
            isObsolete
        );

        if (downloadResult.Status != DownloadStatus.Success || downloadResult.Value == null)
            return new DownloadResult<IDalamudTextureWrap?>(downloadResult.Status, null);

        var icon = await this.RunInLoadQueue
        (
            () => this.TryLoadImage(downloadResult.Value, "icon", url, source.InternalName, PluginIconWidth, PluginIconHeight, true),
            null
        );

        if (icon != null)
        {
            Log.Verbose($"Plugin icon for {source.InternalName} loaded");
            return DownloadResult<IDalamudTextureWrap?>.Ok(icon);
        }

        return this.cancelToken.IsCancellationRequested || isObsolete()
                   ? DownloadResult<IDalamudTextureWrap?>.Skip()
                   : DownloadResult<IDalamudTextureWrap?>.Fail();
    }

    private async Task<DownloadStatus> DownloadPluginImagesAsync
    (
        string                 key,
        ImageCacheEntry        entry,
        long                   generation,
        IDalamudTextureWrap?[] pluginImages,
        PluginImageSource      source
    )
    {
        bool IsObsolete() => !this.IsImageEntryActive(key, entry, generation);
        ulong GetLastSeenFrame() => this.GetImageLastSeenFrame(entry);

        if (!string.IsNullOrEmpty(source.DevPluginDirectory))
        {
            var files = this.GetPluginImageFileInfos(source.DevPluginDirectory)
                            .Where(x => x is { Exists: true })
                            .Select(x => x!)
                            .ToList();

            var fileTasks = new List<Task<DownloadStatus>>();
            for (var i = 0; i < files.Count && i < pluginImages.Length; i++)
            {
                var file = files[i];
                var index = i;
                fileTasks.Add(this.DownloadAndStoreSingleImageFileAsync(key, entry, generation, pluginImages, index, file, source.InternalName, GetLastSeenFrame, IsObsolete));
            }

            if (fileTasks.Count > 0)
            {
                try
                {
                    var fileResults = await Task.WhenAll(fileTasks);
                    if (fileResults.Any(static status => status == DownloadStatus.Success))
                        return DownloadStatus.Success;

                    if (fileResults.All(static status => status == DownloadStatus.Skipped) || IsObsolete())
                        return DownloadStatus.Skipped;
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Failed to load at least one plugin image from filesystem");
                }
            }
        }

        var urls = GetPluginImageUrls(in source)?.Where(x => !string.IsNullOrEmpty(x)).ToList();

        if (urls?.Any() != true)
        {
            Log.Verbose($"Images for {source.InternalName} are not available");
            return DownloadStatus.NotFound;
        }

        var tasks = new List<Task<DownloadStatus>>();
        for (var i = 0; i < urls.Count && i < pluginImages.Length; i++)
        {
            var index = i;
            var url = urls[i]!;
            tasks.Add(this.DownloadAndStoreSingleImageUrlAsync(key, entry, generation, pluginImages, index, url, source.InternalName, GetLastSeenFrame, IsObsolete));
        }

        try
        {
            var results = await Task.WhenAll(tasks);
            if (results.Any(static status => status == DownloadStatus.Success))
                return DownloadStatus.Success;

            if (results.All(static status => status == DownloadStatus.Skipped))
                return DownloadStatus.Skipped;

            if (results.Any(static status => status == DownloadStatus.Failed))
                return DownloadStatus.Failed;

            return DownloadStatus.NotFound;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Failed to load at least one plugin image from network.");
            return DownloadStatus.Failed;
        }
    }

    private async Task<DownloadStatus> DownloadAndStoreSingleImageFileAsync
    (
        string                 key,
        ImageCacheEntry        entry,
        long                   generation,
        IDalamudTextureWrap?[] pluginImages,
        int                    index,
        FileInfo               file,
        string                 internalName,
        Func<ulong>            getLastSeenFrame,
        Func<bool>             isObsolete
    )
    {
        try
        {
            var bytesResult = await this.RunInDownloadQueue
            (
                async token => DownloadResult<byte[]?>.Ok(await File.ReadAllBytesAsync(file.FullName, token)),
                getLastSeenFrame,
                isObsolete
            );

            if (bytesResult.Status != DownloadStatus.Success || bytesResult.Value == null)
                return bytesResult.Status;

            var image = await this.RunInLoadQueue
            (
                () => this.TryLoadImage
                (
                    bytesResult.Value,
                    $"image{index + 1}",
                    file.FullName,
                    internalName,
                    PluginImageWidth,
                    PluginImageHeight,
                    false
                ),
                null
            );

            if (image == null)
                return this.cancelToken.IsCancellationRequested || isObsolete() ? DownloadStatus.Skipped : DownloadStatus.Failed;

            Log.Verbose($"Plugin image{index + 1} for {internalName} loaded from disk");
            this.StorePluginImage(key, entry, generation, pluginImages, index, image);
            return DownloadStatus.Success;
        }
        catch (Exception ex)
        {
            Log.Verbose(ex, $"Failed to load plugin image{index + 1} for {internalName} from {file.FullName}");
            return DownloadStatus.Failed;
        }
    }

    private async Task<DownloadStatus> DownloadAndStoreSingleImageUrlAsync
    (
        string                 key,
        ImageCacheEntry        entry,
        long                   generation,
        IDalamudTextureWrap?[] pluginImages,
        int                    index,
        string                 url,
        string                 internalName,
        Func<ulong>            getLastSeenFrame,
        Func<bool>             isObsolete
    )
    {
        try
        {
            Log.Verbose($"Downloading image{index + 1} for {internalName} from {url}");

            var bytesResult = await this.RunInDownloadQueue
            (
                token => this.DownloadBytesAsync(url, token),
                getLastSeenFrame,
                isObsolete
            );

            if (bytesResult.Status != DownloadStatus.Success || bytesResult.Value == null)
                return bytesResult.Status;

            var image = await this.RunInLoadQueue
            (
                () => this.TryLoadImage
                (
                    bytesResult.Value,
                    $"image{index + 1}",
                    url,
                    internalName,
                    PluginImageWidth,
                    PluginImageHeight,
                    false
                ),
                null
            );

            if (image == null)
                return this.cancelToken.IsCancellationRequested || isObsolete() ? DownloadStatus.Skipped : DownloadStatus.Failed;

            Log.Verbose($"Image{index + 1} for {internalName} loaded");
            this.StorePluginImage(key, entry, generation, pluginImages, index, image);
            return DownloadStatus.Success;
        }
        catch (Exception ex)
        {
            Log.Verbose(ex, $"Failed to load plugin image{index + 1} for {internalName} from {url}");
            return DownloadStatus.Failed;
        }
    }

    private static string? GetPluginIconUrl(in PluginImageSource source)
    {
        if (!source.IconUrl.IsNullOrEmpty())
            return source.IconUrl;

        return source.Dip17Channel.IsNullOrEmpty() ?
                   null :
                   DIP17_IMAGE_URL.Format(source.Dip17Channel!, source.InternalName, "icon.png");
    }

    private static List<string>? GetPluginImageUrls(in PluginImageSource source)
    {
        if (source.ImageUrls is { Count: > 0 })
        {
            if (source.ImageUrls.Count > MaxPluginImages)
            {
                Log.Warning($"Plugin {source.InternalName} has too many images");
                return [.. source.ImageUrls.Take(MaxPluginImages)];
            }

            return [.. source.ImageUrls];
        }

        if (source.Dip17Channel.IsNullOrEmpty())
            return null;

        var output = new List<string>();
        for (var i = 1; i <= MaxPluginImages; i++)
            output.Add(DIP17_IMAGE_URL.Format(source.Dip17Channel!, source.InternalName, $"image{i}.png"));

        return output;
    }

    private FileInfo? GetPluginIconFileInfo(string? devPluginDirectory)
    {
        if (string.IsNullOrEmpty(devPluginDirectory))
            return null;

        var devUrl = new FileInfo(Path.Combine(devPluginDirectory, "images", "icon.png"));
        if (devUrl.Exists)
            return devUrl;

        return null;
    }

    private List<FileInfo?> GetPluginImageFileInfos(string? devPluginDirectory)
    {
        var output = new List<FileInfo?>();

        if (string.IsNullOrEmpty(devPluginDirectory))
            return output;

        for (var i = 1; i <= MaxPluginImages; i++)
        {
            var devUrl = new FileInfo(Path.Combine(devPluginDirectory, "images", $"image{i}.png"));

            if (devUrl.Exists)
            {
                output.Add(devUrl);
                continue;
            }

            output.Add(null);
        }

        return output;
    }

    private enum DownloadStatus
    {
        Success,
        NotFound,
        Failed,
        Skipped,
    }

    private readonly record struct DownloadResult<T>(DownloadStatus Status, T? Value)
    {
        public static DownloadResult<T> Ok(T? value) => new(DownloadStatus.Success, value);

        public static DownloadResult<T> Missing() => new(DownloadStatus.NotFound, default);

        public static DownloadResult<T> Fail() => new(DownloadStatus.Failed, default);

        public static DownloadResult<T> Skip() => new(DownloadStatus.Skipped, default);
    }

    private sealed class DownloadWorkItem
    {
        private readonly Func<ulong> getLastSeenFrame;
        private readonly Func<bool> isObsolete;
        private readonly Func<Task> execute;
        private readonly Action onSkipped;

        public DownloadWorkItem
        (
            Func<ulong> getLastSeenFrame,
            Func<bool>  isObsolete,
            Func<Task>  execute,
            Action      onSkipped
        )
        {
            this.getLastSeenFrame = getLastSeenFrame;
            this.isObsolete = isObsolete;
            this.execute = execute;
            this.onSkipped = onSkipped;
        }

        public ulong LastSeenFrame => this.getLastSeenFrame();

        public bool IsObsolete => this.isObsolete();

        public Task ExecuteAsync() => this.execute();

        public void Skip() => this.onSkipped();
    }

    private sealed class IconCacheEntry
    {
        public LoadedIcon? Loaded;
        public LinkedListNode<string>? LruNode;
        public bool IsInFlight;
        public long Generation;
        public ulong LastSeenFrame;
        public DateTimeOffset? RetryAfterUtc;
    }

    private sealed class ImageCacheEntry
    {
        public IDalamudTextureWrap?[]? Textures;
        public LinkedListNode<string>? LruNode;
        public bool HasAnyTexture;
        public bool IsInFlight;
        public long Generation;
        public ulong LastSeenFrame;
        public DateTimeOffset? RetryAfterUtc;
    }

    /// <summary>
    /// Record for a loaded icon.
    /// </summary>
    /// <param name="Texture">The texture of the icon.</param>
    /// <param name="LoadedSince">The time the icon was loaded at.</param>
    private record LoadedIcon
    (
        IDalamudTextureWrap Texture,
        DateTime            LoadedSince
    );
}
