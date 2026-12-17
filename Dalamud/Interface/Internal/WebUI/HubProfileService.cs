using System;
using System.Linq;
using System.Threading.Tasks;

using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Manages plugin collection profiles and import/export workflows for the unified Hub window.
/// </summary>
internal sealed class HubProfileService
{
    private static readonly ModuleLog Log = ModuleLog.Create<HubProfileService>();

    private readonly Action         onStateChanged;
    private readonly HubBusyTracker busyTracker;

    public HubProfileService(Action onStateChanged, HubBusyTracker busyTracker)
    {
        this.onStateChanged = onStateChanged;
        this.busyTracker    = busyTracker;
    }

    public async Task ToggleProfileAsync(string guidText, bool enable)
    {
        if (!this.busyTracker.TryBegin("profile", guidText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid))
                throw new ArgumentException("Invalid profile ID.");

            var profileManager = Service<ProfileManager>.Get();
            Profile? profile;
            using (profileManager.GetSyncScope())
                profile = profileManager.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is null)
                throw new InvalidOperationException("Profile not found.");
            if (profile.IsEnabled == enable)
            {
                this.busyTracker.End(null);
                return;
            }

            await profile.SetStateAsync(enable, apply: true);
            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubProfileService] ToggleProfileAsync failed");
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public void CreateProfile(string name)
    {
        var profile = Service<ProfileManager>.Get().AddNewProfile();
        if (!string.IsNullOrWhiteSpace(name))
            profile.Name = name.Trim();
        this.onStateChanged();
    }

    public async Task DeleteProfileAsync(string guidText)
    {
        if (!this.busyTracker.TryBegin("deleteProfile", guidText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid))
                throw new ArgumentException("Invalid profile ID.");

            var pm = Service<ProfileManager>.Get();
            Profile? profile;
            using (pm.GetSyncScope())
                profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is not null && !profile.IsDefaultProfile)
            {
                await pm.DeleteProfileAsync(profile);
                await pm.ApplyAllWantStatesAsync("Delete profile");
            }

            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubProfileService] DeleteProfileAsync failed");
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public void RenameProfile(string guidText, string name)
    {
        if (!Guid.TryParse(guidText, out var guid))
            return;

        var trimmed = name.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return;

        var pm = Service<ProfileManager>.Get();
        Profile? profile;
        using (pm.GetSyncScope())
            profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
        if (profile is null || profile.IsDefaultProfile)
            return;

        profile.Name = trimmed;
        this.onStateChanged();
    }

    public void SetProfileStartupPolicy(string guidText, string policyText)
    {
        if (!Guid.TryParse(guidText, out var guid) ||
            !Enum.TryParse<ProfileModelV1.ProfileStartupPolicy>(policyText, ignoreCase: true, out var policy))
            return;

        var pm = Service<ProfileManager>.Get();
        Profile? profile;
        using (pm.GetSyncScope())
            profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
        if (profile is null || profile.IsDefaultProfile)
            return;

        profile.StartupPolicy = policy;
        this.onStateChanged();
    }

    public async Task AddPluginToProfileAsync(string guidText, string workingIdText)
    {
        if (!this.busyTracker.TryBegin("profilePlugin", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid) || !Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid profile or plugin ID.");

            var pm = Service<ProfileManager>.Get();
            Profile? profile;
            using (pm.GetSyncScope())
                profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is null)
                throw new InvalidOperationException("Profile not found.");
            if (profile.IsDefaultProfile)
                throw new InvalidOperationException("Cannot manually add plugins to default profile.");

            var plugin = HubPluginCatalogBuilder.FindInstalledByWorkingId(Service<PluginManager>.Get(), wid)
                         ?? throw new InvalidOperationException("Plugin not found.");
            await profile.AddOrUpdateAsync(wid, plugin.Manifest.InternalName, true, apply: true);
            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubProfileService] AddPluginToProfileAsync failed");
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task RemovePluginFromProfileAsync(string guidText, string workingIdText)
    {
        if (!this.busyTracker.TryBegin("profilePlugin", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid) || !Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid profile or plugin ID.");

            var pm = Service<ProfileManager>.Get();
            Profile? profile;
            using (pm.GetSyncScope())
                profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is null)
                throw new InvalidOperationException("Profile not found.");
            if (profile.IsDefaultProfile)
                throw new InvalidOperationException("Cannot remove plugins directly from default profile.");

            await profile.RemoveAsync(wid, apply: true);
            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubProfileService] RemovePluginFromProfileAsync failed");
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task TogglePluginInProfileAsync(string guidText, string workingIdText, bool enable)
    {
        if (!this.busyTracker.TryBegin("profilePlugin", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid) || !Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid profile or plugin ID.");

            var pm = Service<ProfileManager>.Get();
            Profile? profile;
            using (pm.GetSyncScope())
                profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is null)
                throw new InvalidOperationException("Profile not found.");

            var entry = profile.Plugins.FirstOrDefault(x => x.WorkingPluginId == wid)
                        ?? throw new InvalidOperationException("Plugin not found in profile.");

            await profile.AddOrUpdateAsync(wid, entry.InternalName, enable, apply: true);
            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubProfileService] TogglePluginInProfileAsync failed");
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public string? ExportProfile(string guidText)
    {
        if (!Guid.TryParse(guidText, out var guid))
            return null;

        var pm = Service<ProfileManager>.Get();
        using (pm.GetSyncScope())
            return pm.Profiles.FirstOrDefault(p => p.Guid == guid)?.Model.SerializeForShare();
    }

    public (bool Ok, string? Error) ImportProfile(string shareData)
    {
        var trimmed = shareData.Trim();
        if (trimmed.Length < 3)
            return (false, "Invalid collection share string.");

        try
        {
            var imported = Service<ProfileManager>.Get().ImportProfile(trimmed);
            if (imported is null)
                return (false, "Could not parse collection share string.");

            this.onStateChanged();
            return (true, null);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "[HubProfileService] ImportProfile failed");
            return (false, ex.Message);
        }
    }

    public void CloneProfile(string guidText)
    {
        if (!Guid.TryParse(guidText, out var guid))
            return;

        var pm = Service<ProfileManager>.Get();
        Profile? profile;
        using (pm.GetSyncScope())
            profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
        if (profile is null || profile.IsDefaultProfile)
            return;

        pm.CloneProfile(profile);
        this.onStateChanged();
    }
}
