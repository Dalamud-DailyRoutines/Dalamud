using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>Tracks active virtual host mappings across WebView windows and guards folder conflicts.</summary>
internal sealed class WebViewVirtualHostRegistry
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, HostEntry> entries = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Registers <paramref name="ownerId"/> for <paramref name="hostName"/> mapped to <paramref name="folderPath"/>.
    /// Returns <see langword="true"/> when this call establishes a new active mapping.
    /// </summary>
    /// <param name="ownerId">Unique identifier of the owning WebView window or surface.</param>
    /// <param name="hostName">Virtual HTTPS host name.</param>
    /// <param name="folderPath">Local asset directory bound to the host name.</param>
    /// <returns>
    /// <see langword="true"/> if this is the first active owner for the host; otherwise <see langword="false"/>.
    /// </returns>
    public bool Register(string ownerId, string hostName, string folderPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownerId);
        ArgumentException.ThrowIfNullOrWhiteSpace(hostName);
        ArgumentException.ThrowIfNullOrWhiteSpace(folderPath);

        var normalizedFolder = NormalizeFolder(folderPath);
        lock (this.gate)
        {
            if (this.entries.TryGetValue(hostName, out var entry) && entry.Owners.Count > 0)
            {
                if (!string.Equals(entry.NormalizedFolder, normalizedFolder, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"Virtual host '{hostName}' is already mapped to '{entry.NormalizedFolder}'.");
                }
            }
            else
            {
                entry = new HostEntry(normalizedFolder);
                this.entries[hostName] = entry;
            }

            entry.Owners.Add(ownerId);
            return entry.Owners.Count == 1;
        }
    }

    /// <summary>Releases all virtual host references held by <paramref name="ownerId"/>.</summary>
    /// <param name="ownerId">Unique identifier of the disposed owner.</param>
    /// <returns>Host names that now have zero remaining active owners.</returns>
    public IReadOnlyList<string> ReleaseOwner(string ownerId)
    {
        if (string.IsNullOrWhiteSpace(ownerId))
            return Array.Empty<string>();

        List<string>? released = null;
        lock (this.gate)
        {
            foreach (var pair in this.entries)
            {
                if (!pair.Value.Owners.Remove(ownerId) || pair.Value.Owners.Count > 0)
                    continue;

                released ??= [];
                released.Add(pair.Key);
            }

            if (released != null)
            {
                foreach (var host in released)
                    this.entries.Remove(host);
            }
        }

        return released ?? (IReadOnlyList<string>)Array.Empty<string>();
    }

    /// <summary>Clears all tracked virtual host registrations.</summary>
    public void Clear()
    {
        lock (this.gate)
            this.entries.Clear();
    }

    private static string NormalizeFolder(string folderPath) =>
        Path.GetFullPath(folderPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

    private sealed class HostEntry(string normalizedFolder)
    {
        public string NormalizedFolder { get; } = normalizedFolder;

        public HashSet<string> Owners { get; } = new(StringComparer.Ordinal);
    }
}
