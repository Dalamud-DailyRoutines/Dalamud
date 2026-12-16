using System.IO;
using System.Text;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Loads the embedded JavaScript runtime (<c>webview-runtime.js</c>) injected into WebView surfaces.
/// </summary>
internal static class WebViewRuntimeScript
{
    private const string RESOURCE_NAME = "webview-runtime.js";

    private static readonly Lazy<string> ScriptLoader = new(LoadScript);

    /// <summary>Gets the document-creation script injected into WebView surfaces.</summary>
    public static string Script => ScriptLoader.Value;

    private static string LoadScript()
    {
        var assembly = typeof(WebViewRuntimeScript).Assembly;
        using var stream = assembly.GetManifestResourceStream
                               (RESOURCE_NAME) ??
                           throw new InvalidOperationException($"Embedded resource '{RESOURCE_NAME}' was not found.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }
}
