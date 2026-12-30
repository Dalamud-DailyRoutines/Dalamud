using System.Collections.Generic;
using System.Text.Json.Serialization;
using LegacyJsonIgnoreAttribute = Newtonsoft.Json.JsonIgnoreAttribute;
using LegacyJsonPropertyAttribute = Newtonsoft.Json.JsonPropertyAttribute;

namespace Dalamud.Interface.Windowing.Persistence;

/// <summary>
/// Class representing a Window System preset.
/// </summary>
internal class PresetModel
{
    /// <summary>
    /// Gets or sets the ID of this preset.
    /// </summary>
    [JsonPropertyName("id")]
    [LegacyJsonProperty("id")]
    public Guid Id { get; set; }

    /// <summary>
    /// Gets or sets the name of this preset.
    /// </summary>
    [JsonPropertyName("n")]
    [LegacyJsonProperty("n")]
    public string Name { get; set; } = "New Preset";

    /// <summary>
    /// Gets or sets a dictionary containing the windows in the preset, mapping their ID to the preset.
    /// </summary>
    [JsonPropertyName("w")]
    [LegacyJsonProperty("w")]
    public Dictionary<uint, PresetWindow> Windows { get; set; } = [];

    /// <summary>
    /// Class representing a window in a preset.
    /// </summary>
    internal class PresetWindow
    {
        /// <summary>
        /// Gets or sets a value indicating whether the window is pinned.
        /// </summary>
        [JsonPropertyName("p")]
        [LegacyJsonProperty("p")]
        public bool IsPinned { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the window is clickthrough.
        /// </summary>
        [JsonPropertyName("ct")]
        [LegacyJsonProperty("ct")]
        public bool IsClickThrough { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the window is topmost.
        /// </summary>
        [JsonPropertyName("tm")]
        [LegacyJsonProperty("tm")]
        public bool IsTopMost { get; set; }

        /// <summary>
        /// Gets or sets the window's opacity override.
        /// </summary>
        [JsonPropertyName("a")]
        [LegacyJsonProperty("a")]
        public float? Alpha { get; set; }

        /// <summary>
        /// Gets or sets a value overriding the global blur factor.
        /// </summary>
        [JsonPropertyName("b")]
        [LegacyJsonProperty("b")]
        public float? BlurFactorOverride { get; set; }

        /// <summary>
        /// Gets a value indicating whether this preset is in the default state.
        /// </summary>
        [JsonIgnore]
        [LegacyJsonIgnore]
        public bool IsDefault =>
            !this.IsPinned       &&
            !this.IsClickThrough &&
            !this.Alpha.HasValue;
    }
}
