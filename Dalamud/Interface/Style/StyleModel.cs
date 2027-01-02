using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Text.Json.Serialization;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Colors;
using Dalamud.Utility;
using Dalamud.Utility.JSON;
using Newtonsoft.Json;
using Serilog;
using JsonSerializer = System.Text.Json.JsonSerializer;

namespace Dalamud.Interface.Style;

/// <summary>
/// Superclass for all versions of the Dalamud style model.
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "$style")]
[JsonDerivedType(typeof(StyleModelV1), "v1")]
public abstract class StyleModel
{
    private static int  NumPushedStyles;
    private static int  NumPushedColors;
    private static bool HasPushedOnce;

    /// <summary>
    /// Gets or sets the name of the style model.
    /// </summary>
    [JsonProperty("name")]
    [JsonPropertyName("name")]
    public string Name { get; set; } = "Unknown";

    /// <summary>
    /// Gets or sets class representing Dalamud-builtin <see cref="ImGuiColors"/>.
    /// </summary>
    [JsonProperty("dol")]
    [JsonPropertyName("dol")]
    public DalamudColors? BuiltInColors { get; set; }

    /// <summary>
    /// Gets or sets version number of this model.
    /// </summary>
    [JsonProperty("ver")]
    [JsonPropertyName("ver")]
    public int Version { get; set; }

    /// <summary>
    /// Get a StyleModel based on the current Dalamud style, with the current version.
    /// </summary>
    /// <returns>The current style.</returns>
    public static StyleModel GetFromCurrent() => StyleModelV1.Get();

    /// <summary>
    /// Get the current style model, as per configuration.
    /// </summary>
    /// <returns>The current style, as per configuration.</returns>
    public static StyleModel? GetConfiguredStyle()
    {
        var configuration = Service<DalamudConfiguration>.Get();
        return configuration.SavedStyles?.FirstOrDefault(x => x.Name == configuration.ChosenStyle);
    }

    /// <summary>
    /// Get an enumerable of all saved styles.
    /// </summary>
    /// <returns>Enumerable of saved styles.</returns>
    public static IEnumerable<StyleModel>? GetConfiguredStyles() => Service<DalamudConfiguration>.Get().SavedStyles;

    /// <summary>
    /// Deserialize a style model.
    /// </summary>
    /// <param name="model">The serialized model.</param>
    /// <returns>The deserialized model.</returns>
    /// <exception cref="ArgumentException">Thrown in case the version of the model is not known.</exception>
    public static StyleModel? Deserialize(string model)
    {
        if (string.IsNullOrEmpty(model) || !model.StartsWith(StyleModelV1.SerializedPrefix, StringComparison.Ordinal))
            throw new ArgumentException("Was not a compressed style model.");

        var json = Util.DecompressString(Convert.FromBase64String(model[StyleModelV1.SerializedPrefix.Length..]));
        return JsonSerializer.Deserialize<StyleModelV1>(json, InternalJSONOptions.Compact);
    }

    /// <summary>
    /// [TEMPORARY] Transfer old non-polymorphic style models to the new format.
    /// </summary>
    public static void TransferOldModels()
    {
        var configuration = Service<DalamudConfiguration>.Get();

        if (configuration.SavedStylesOld == null)
            return;

        configuration.SavedStyles = [.. configuration.SavedStylesOld];

        Log.Information("Transferred {NumStyles} styles", configuration.SavedStyles.Count);

        configuration.SavedStylesOld = null;
        configuration.QueueSave();
    }

    /// <summary>
    /// Serialize this style model.
    /// </summary>
    /// <returns>Serialized style model as string.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when the version of the style model is unknown.</exception>
    public string Serialize()
    {
        var prefix = this switch
        {
            StyleModelV1 => StyleModelV1.SerializedPrefix,
            _            => throw new ArgumentOutOfRangeException()
        };
        return prefix + Convert.ToBase64String(Util.CompressString(JsonSerializer.Serialize(this, this.GetType(), InternalJSONOptions.Compact)));
    }

    public abstract StyleModel Clone();

    /// <summary>
    /// Apply this style model to ImGui.
    /// </summary>
    public abstract void Apply();

    /// <summary>
    /// Push this StyleModel into the ImGui style/color stack.
    /// </summary>
    public abstract void Push();

    /// <summary>
    /// Pop this style model from the ImGui style/color stack.
    /// </summary>
    public void Pop()
    {
        if (!HasPushedOnce)
            throw new InvalidOperationException("Wasn't pushed at least once.");

        ImGui.PopStyleVar(NumPushedStyles);
        ImGui.PopStyleColor(NumPushedColors);
    }

    /// <summary>
    /// Push a style var.
    /// </summary>
    /// <param name="style">Style kind.</param>
    /// <param name="arg">Style var.</param>
    protected void PushStyleHelper(ImGuiStyleVar style, float arg)
    {
        ImGui.PushStyleVar(style, arg);

        if (!HasPushedOnce)
            NumPushedStyles++;
    }

    /// <summary>
    /// Push a style var.
    /// </summary>
    /// <param name="style">Style kind.</param>
    /// <param name="arg">Style var.</param>
    protected void PushStyleHelper(ImGuiStyleVar style, Vector2 arg)
    {
        ImGui.PushStyleVar(style, arg);

        if (!HasPushedOnce)
            NumPushedStyles++;
    }

    /// <summary>
    /// Push a style color.
    /// </summary>
    /// <param name="color">Color kind.</param>
    /// <param name="value">Color value.</param>
    protected void PushColorHelper(ImGuiCol color, Vector4 value)
    {
        ImGui.PushStyleColor(color, value);

        if (!HasPushedOnce)
            NumPushedColors++;
    }

    /// <summary>
    /// Indicate that you have pushed.
    /// </summary>
    protected void DonePushing() => HasPushedOnce = true;
}
