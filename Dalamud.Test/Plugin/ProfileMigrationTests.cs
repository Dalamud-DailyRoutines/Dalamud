using System;
using System.Collections.Generic;
using System.Linq;

using Dalamud.Configuration.Internal;
using Dalamud.Plugin.Internal.Profiles;

using Xunit;

namespace Dalamud.Test.Plugin;

// Only the constructor may be used here: resolving Service<PluginManager> blocks without a service container.
public class ProfileMigrationTests
{
    private const ulong CharacterId = 1;

    [Theory]
    [InlineData(null, true, true)]
    [InlineData(null, false, false)]
    [InlineData(ProfileModelV1.ProfileStartupPolicy.RememberState, true, true)]
    [InlineData(ProfileModelV1.ProfileStartupPolicy.RememberState, false, false)]
    [InlineData(ProfileModelV1.ProfileStartupPolicy.AlwaysEnable, false, true)]
    [InlineData(ProfileModelV1.ProfileStartupPolicy.AlwaysDisable, true, false)]
    public void RegularCollection_MovesEffectiveStateIntoStore(
        ProfileModelV1.ProfileStartupPolicy? policy, bool collectionEnabled, bool expected)
    {
        var wanted = Guid.NewGuid();
        var unwanted = Guid.NewGuid();
        var collection = CreateCollection(collectionEnabled, policy, (wanted, true), (unwanted, false));
        var config = CreateConfig([], collection);

        _ = new ProfileManager(config);

        Assert.Equal(expected, GetStoredState(config, wanted));
        Assert.False(GetStoredState(config, unwanted));

        // Collections are plain presets afterwards and must keep their contents.
        Assert.False(collection.IsEnabled);
        Assert.Equal(ProfileModelV1.ProfileStartupPolicy.RememberState, collection.StartupPolicy ?? ProfileModelV1.ProfileStartupPolicy.RememberState);
        Assert.Equal([wanted, unwanted], collection.Plugins.Select(x => x.WorkingPluginId));
        Assert.True(config.LegacyCollectionStateMigrated);
    }

    [Fact]
    public void PluginInSeveralCollections_IsEnabledIfAnyCollectionWantsIt()
    {
        var id = Guid.NewGuid();

        var enabledLast = CreateConfig([], CreateCollection(false, null, (id, true)), CreateCollection(true, null, (id, true)));
        _ = new ProfileManager(enabledLast);
        Assert.True(GetStoredState(enabledLast, id));

        var enabledFirst = CreateConfig([], CreateCollection(true, null, (id, true)), CreateCollection(false, null, (id, true)));
        _ = new ProfileManager(enabledFirst);
        Assert.True(GetStoredState(enabledFirst, id));
    }

    [Fact]
    public void DisabledCollection_DoesNotOverrideEnabledPluginInStore()
    {
        var id = Guid.NewGuid();
        var config = CreateConfig([(id, true)], CreateCollection(false, null, (id, true)));

        _ = new ProfileManager(config);

        Assert.True(GetStoredState(config, id));
    }

    [Theory]
    [InlineData(null, true, true)]
    [InlineData(null, false, false)]
    [InlineData(ProfileModelV1.ProfileStartupPolicy.AlwaysEnable, false, true)]
    [InlineData(ProfileModelV1.ProfileStartupPolicy.AlwaysDisable, true, false)]
    public void CharacterCollection_KeepsBindingOnlyIfItWasActive(
        ProfileModelV1.ProfileStartupPolicy? policy, bool collectionEnabled, bool expectedBinding)
    {
        var exclusive = Guid.NewGuid();
        var shared = Guid.NewGuid();
        var collection = CreateCharacterCollection(collectionEnabled, policy, (exclusive, true), (shared, false));
        var config = CreateConfig([(shared, true)], collection);

        _ = new ProfileManager(config);

        Assert.Equal(expectedBinding, collection.EnableForCharacters);
        Assert.Equal(CharacterId, Assert.Single(collection.EnabledCharacters).ContentId);

        // Nobody is logged in yet, so exclusive plugins start disabled and existing entries are left alone.
        Assert.False(GetStoredState(config, exclusive));
        Assert.True(GetStoredState(config, shared));
    }

    [Fact]
    public void CharacterBindingEnabledAfterMigration_SurvivesRestart()
    {
        var collection = CreateCharacterCollection(false, null, (Guid.NewGuid(), true));
        var config = CreateConfig([], collection);

        _ = new ProfileManager(config);
        Assert.False(collection.EnableForCharacters);

        // IsEnabled stays false for every migrated collection; it must not be read as "turned off" again.
        collection.EnableForCharacters = true;
        _ = new ProfileManager(config);

        Assert.True(collection.EnableForCharacters);
    }

    [Fact]
    public void PluginDisabledAfterMigration_StaysDisabledAfterRestart()
    {
        var id = Guid.NewGuid();
        var config = CreateConfig([], CreateCollection(true, ProfileModelV1.ProfileStartupPolicy.AlwaysEnable, (id, true)));

        _ = new ProfileManager(config);
        GetStore(config).Plugins.Single(x => x.WorkingPluginId == id).IsEnabled = false;
        _ = new ProfileManager(config);

        Assert.False(GetStoredState(config, id));
        Assert.Single(GetStore(config).Plugins);
    }

    [Fact]
    public void EntriesWithoutWorkingPluginId_AreNotAddedToStore()
    {
        var config = CreateConfig([], CreateCollection(true, null, (Guid.Empty, true)));

        _ = new ProfileManager(config);

        Assert.Empty(GetStore(config).Plugins);
    }

    private static DalamudConfiguration CreateConfig((Guid Id, bool Enabled)[] store, params ProfileModelV1[] collections) =>
        new()
        {
            DefaultProfile = new ProfileModelV1 { Plugins = CreateEntries(store) },
            SavedProfiles = [.. collections],
        };

    private static ProfileModelV1 CreateCollection(
        bool enabled, ProfileModelV1.ProfileStartupPolicy? policy, params (Guid Id, bool Enabled)[] plugins) =>
        new()
        {
            Guid = Guid.NewGuid(),
            Name = "Collection",
            IsEnabled = enabled,
            StartupPolicy = policy,
            Plugins = CreateEntries(plugins),
        };

    private static ProfileModelV1 CreateCharacterCollection(
        bool enabled, ProfileModelV1.ProfileStartupPolicy? policy, params (Guid Id, bool Enabled)[] plugins)
    {
        var collection = CreateCollection(enabled, policy, plugins);
        collection.EnableForCharacters = true;
        collection.EnabledCharacters = [new("Character", CharacterId, "World")];
        return collection;
    }

    private static List<ProfileModelV1.ProfileModelV1Plugin> CreateEntries((Guid Id, bool Enabled)[] plugins) =>
        [.. plugins.Select(x => new ProfileModelV1.ProfileModelV1Plugin { InternalName = "Plugin", WorkingPluginId = x.Id, IsEnabled = x.Enabled })];

    private static ProfileModelV1 GetStore(DalamudConfiguration config) => Assert.IsType<ProfileModelV1>(config.DefaultProfile);

    private static bool GetStoredState(DalamudConfiguration config, Guid id) =>
        Assert.Single(GetStore(config).Plugins, x => x.WorkingPluginId == id).IsEnabled;
}
