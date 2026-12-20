using System.Collections.Generic;
using System.Reflection;

using Dalamud.Logging.Internal;
using Dalamud.Utility;

using Newtonsoft.Json;
using Newtonsoft.Json.Serialization;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// Class representing a profile.
/// </summary>
public abstract class ProfileModel
{
    private static readonly ModuleLog Log = ModuleLog.Create<ProfileModel>();

    /// <summary>
    /// Gets or sets the ID of the profile.
    /// </summary>
    [JsonProperty("id")]
    public Guid Guid { get; set; } = Guid.Empty;

    /// <summary>
    /// Gets or sets the name of the profile.
    /// </summary>
    [JsonProperty("n")]
    public string Name { get; set; } = "New Collection";

    /// <summary>
    /// Deserialize a profile into a model.
    /// </summary>
    /// <param name="model">The string to decompress.</param>
    /// <returns>The parsed model, or <see langword="null"/> if the share string is invalid.</returns>
    public static ProfileModel? Deserialize(string? model)
    {
        if (string.IsNullOrWhiteSpace(model))
            return null;

        var trimmed = model.Trim();
        if (trimmed.Length <= 3 || !trimmed.StartsWith(ProfileModelV1.SerializedPrefix, StringComparison.Ordinal))
            return null;

        try
        {
            var json = Util.DecompressString(Convert.FromBase64String(trimmed[3..]));
            return JsonConvert.DeserializeObject<ProfileModelV1>(json);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "Failed to deserialize profile share string");
            return null;
        }
    }

    /// <summary>
    /// Serialize this model into a string usable for sharing, without including GUIDs.
    /// </summary>
    /// <returns>The serialized representation of the model.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when an unsupported model is serialized.</exception>
    public string SerializeForShare()
    {
        var prefix = this switch
        {
            ProfileModelV1 => ProfileModelV1.SerializedPrefix,
            _ => throw new ArgumentOutOfRangeException(),
        };

        // HACK: Just filter the ID for now, we should split the sharing + saving model
        var serialized = JsonConvert.SerializeObject(this, new JsonSerializerSettings()
        {
            ContractResolver = new IgnorePropertiesResolver(["WorkingPluginId", "StartupPolicy", "EnableForCharacters", "EnabledCharacters"]),
        });

        return prefix + Convert.ToBase64String(Util.CompressString(serialized));
    }

    // Short helper class to ignore some properties from serialization
    private class IgnorePropertiesResolver(IEnumerable<string> propNamesToIgnore) : DefaultContractResolver
    {
        private readonly HashSet<string> ignoreProps = new(propNamesToIgnore);

        protected override JsonProperty CreateProperty(MemberInfo member, MemberSerialization memberSerialization)
        {
            var property = base.CreateProperty(member, memberSerialization);
            if (this.ignoreProps.Contains(property.PropertyName))
            {
                property.ShouldSerialize = _ => false;
            }

            return property;
        }
    }
}
