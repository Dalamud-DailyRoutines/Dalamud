namespace Dalamud.Plugin.Internal;

/// <summary>
/// Represents the kind of operation tracked for a plugin.
/// </summary>
internal enum PluginOperationKind
{
    Install,
    Update,
    Enable,
    Disable,
    Reload,
    Uninstall,
    ResetConfig,
}

/// <summary>
/// Represents the current lifecycle stage of a tracked plugin operation.
/// </summary>
internal enum PluginOperationStage
{
    Queued,
    Downloading,
    Extracting,
    Unloading,
    Installing,
    Loading,
    Completed,
    Failed,
    Canceled,
}

/// <summary>
/// Categorizes errors produced by plugin operations for user-facing feedback.
/// </summary>
internal enum PluginErrorCategory
{
    None,
    NetworkTimeout,
    HttpNotFound,
    HttpError,
    CorruptArchive,
    InvalidPackage,
    FileInUse,
    IoError,
    UnloadFailed,
    LoadFailed,
    PreconditionFailed,
    Canceled,
    Unknown,
}

/// <summary>
/// Represents a snapshot of download progress.
/// </summary>
/// <param name="BytesReceived">Total bytes received so far.</param>
/// <param name="TotalBytes">Total expected bytes, or <see langword="null"/> if unknown.</param>
/// <param name="BytesPerSecond">Smoothed download throughput in bytes per second.</param>
internal readonly record struct DownloadProgress(long BytesReceived, long? TotalBytes, double BytesPerSecond)
{
    /// <summary>
    /// Gets the normalized download fraction in the range [0, 1], or <see langword="null"/> if total size is unknown.
    /// </summary>
    public float? Fraction => this.TotalBytes is > 0
                                  ? Math.Clamp((float)this.BytesReceived / this.TotalBytes.Value, 0f, 1f)
                                  : null;
}

/// <summary>
/// Immutable snapshot of a tracked plugin operation for UI and diagnostics.
/// </summary>
internal sealed record PluginOperationSnapshot(
    Guid OperationId,
    Guid? BatchId,
    string LockKey,
    string PluginKey,
    string DisplayName,
    PluginOperationKind Kind,
    PluginOperationStage Stage,
    DownloadProgress? Download,
    bool CanCancel,
    bool CanRetry,
    PluginErrorCategory ErrorCategory,
    string? ErrorMessage,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? FinishedAtUtc);

/// <summary>
/// Helper methods for building canonical lock keys and plugin identity keys.
/// </summary>
internal static class PluginOperationKeys
{
    /// <summary>
    /// Builds the mutual-exclusion lock key for a regular plugin.
    /// </summary>
    /// <param name="internalName">Plugin internal name.</param>
    /// <returns>Canonical lock key.</returns>
    public static string GetLockKeyForRegular(string internalName) =>
        $"regular:{internalName.ToLowerInvariant()}";

    /// <summary>
    /// Builds the mutual-exclusion lock key for a development plugin.
    /// </summary>
    /// <param name="workingPluginId">Working plugin ID.</param>
    /// <returns>Canonical lock key.</returns>
    public static string GetLockKeyForDev(Guid workingPluginId) =>
        $"dev:{workingPluginId:N}";

    /// <summary>
    /// Builds the identity key for an installed plugin.
    /// </summary>
    /// <param name="workingPluginId">Working plugin ID.</param>
    /// <returns>Canonical plugin key.</returns>
    public static string GetInstalledPluginKey(Guid workingPluginId) =>
        $"installed:{workingPluginId:N}";

    /// <summary>
    /// Builds the identity key for a remote plugin manifest.
    /// </summary>
    /// <param name="repoUrl">Repository URL.</param>
    /// <param name="internalName">Plugin internal name.</param>
    /// <returns>Canonical plugin key.</returns>
    public static string GetRemotePluginKey(string repoUrl, string internalName) =>
        $"remote:{repoUrl.Trim().ToLowerInvariant()}|{internalName}";
}
