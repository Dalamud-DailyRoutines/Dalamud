using System;
using System.Buffers.Binary;
using System.IO;
using System.IO.Compression;
using System.Threading;

using Dalamud.Data;
using Dalamud.Interface.Textures;
using Dalamud.Interface.Textures.Internal;
using Dalamud.IoC;

using Lumina.Data.Files;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Resolves Lumina game icons on demand into cached PNG files for WebView surfaces.
/// </summary>
internal sealed class WebViewAssetBridge
{
    private static readonly byte[] PngSignature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    private static readonly uint[] CrcTable = BuildCrcTable();

    private readonly string iconCacheDir;
    private readonly Lock[] stripeLocks;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebViewAssetBridge"/> class.
    /// </summary>
    public WebViewAssetBridge(string configRoot)
    {
        this.iconCacheDir = Path.Combine(configRoot, "cefCache", "icons");
        Directory.CreateDirectory(this.iconCacheDir);
        this.stripeLocks = new Lock[16];
        for (var i = 0; i < this.stripeLocks.Length; i++)
            this.stripeLocks[i] = new Lock();
    }

    /// <summary>
    /// Ensures a PNG file exists in the shared icon disk cache for the requested game icon.
    /// </summary>
    public bool TryEnsureIconPng(uint iconId, bool isHq, bool hiRes, out string filePath)
    {
        filePath = string.Empty;
        if (iconId == 0)
            return false;

        var fileName = $"{iconId}{(isHq ? "_hq" : string.Empty)}{(hiRes ? "_hr" : string.Empty)}.png";
        var targetPath = Path.Combine(this.iconCacheDir, fileName);
        if (IsNonEmptyFile(targetPath))
        {
            filePath = targetPath;
            return true;
        }

        lock (this.stripeLocks[iconId % (uint)this.stripeLocks.Length])
        {
            if (IsNonEmptyFile(targetPath))
            {
                filePath = targetPath;
                return true;
            }

            var tm = Service<TextureManager>.GetNullable();
            var dm = Service<DataManager>.GetNullable();
            if (tm is null || dm is null)
                return false;

            var lookup = new GameIconLookup(iconId, isHq, hiRes);
            if (!tm.TryGetIconPath(lookup, out var texPath) || string.IsNullOrEmpty(texPath))
                return false;

            var texFile = dm.GetFile<TexFile>(texPath);
            if (texFile is null || texFile.Header.Width == 0 || texFile.Header.Height == 0)
                return false;

            var png = EncodeBgraToPng(texFile.ImageData, texFile.Header.Width, texFile.Header.Height);
            if (png.Length == 0)
                return false;

            Directory.CreateDirectory(this.iconCacheDir);
            var tmpPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";
            File.WriteAllBytes(tmpPath, png);
            File.Move(tmpPath, targetPath, overwrite: true);
            filePath = targetPath;
            return true;
        }
    }

    private static bool IsNonEmptyFile(string path)
    {
        try
        {
            return File.Exists(path) && new FileInfo(path).Length > 0;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static byte[] EncodeBgraToPng(ReadOnlySpan<byte> bgra, int width, int height)
    {
        if (width <= 0 || height <= 0 || bgra.Length < width * height * 4)
            return [];

        using var ms = new MemoryStream(width * height);
        ms.Write(PngSignature);

        Span<byte> ihdr = stackalloc byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr[..4], width);
        BinaryPrimitives.WriteInt32BigEndian(ihdr[4..8], height);
        ihdr[8] = 8;  // Bit depth
        ihdr[9] = 6;  // Color type: RGBA
        ihdr[10] = 0; // Compression
        ihdr[11] = 0; // Filter
        ihdr[12] = 0; // Interlace
        WriteChunk(ms, "IHDR"u8, ihdr);

        using var compressed = new MemoryStream();
        using (var zlib = new ZLibStream(compressed, CompressionLevel.Fastest, leaveOpen: true))
        {
            var stride = width * 4;
            var row = new byte[stride + 1];
            row[0] = 0; // Filter type: None
            for (var y = 0; y < height; y++)
            {
                var srcRow = y * stride;
                for (var x = 0; x < width; x++)
                {
                    var s = srcRow + (x * 4);
                    var d = 1 + (x * 4);
                    row[d] = bgra[s + 2];     // R
                    row[d + 1] = bgra[s + 1]; // G
                    row[d + 2] = bgra[s];     // B
                    row[d + 3] = bgra[s + 3]; // A
                }

                zlib.Write(row);
            }
        }

        WriteChunk(ms, "IDAT"u8, compressed.ToArray());
        WriteChunk(ms, "IEND"u8, []);
        return ms.ToArray();
    }

    private static void WriteChunk(Stream dst, ReadOnlySpan<byte> type4, ReadOnlySpan<byte> data)
    {
        Span<byte> lenBuf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, data.Length);
        dst.Write(lenBuf);
        dst.Write(type4);
        if (!data.IsEmpty)
            dst.Write(data);

        var crc = 0xFFFFFFFFu;
        crc = UpdateCrc(crc, type4);
        crc = UpdateCrc(crc, data);
        BinaryPrimitives.WriteUInt32BigEndian(lenBuf, crc ^ 0xFFFFFFFFu);
        dst.Write(lenBuf);
    }

    private static uint UpdateCrc(uint crc, ReadOnlySpan<byte> data)
    {
        foreach (var b in data)
            crc = CrcTable[(crc ^ b) & 0xFF] ^ (crc >> 8);
        return crc;
    }

    private static uint[] BuildCrcTable()
    {
        var table = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            var c = n;
            for (var k = 0; k < 8; k++)
                c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            table[n] = c;
        }

        return table;
    }
}
