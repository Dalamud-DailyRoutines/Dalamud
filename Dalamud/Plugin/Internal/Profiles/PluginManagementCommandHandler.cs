using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Dalamud.Game;
using Dalamud.Game.Command;
using Dalamud.Game.Gui;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Services;
using Serilog;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 负责插件方案切换、文件夹批处理与单插件启停的聊天指令。
/// </summary>
[ServiceManager.EarlyLoadedService]
internal sealed class PluginManagementCommandHandler : IInternalDisposableService
{
    private readonly CommandManager cmd;
    private readonly ProfileManager profileManager;
    private readonly PluginManager  pluginManager;
    private readonly ChatGui        chat;
    private readonly Framework      framework;

    private readonly List<(Target Target, PluginCommandOperation Operation)> commandQueue = [];

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginManagementCommandHandler"/> class.
    /// </summary>
    /// <param name="cmd">指令管理器。</param>
    /// <param name="profileManager">方案与文件夹管理器。</param>
    /// <param name="pluginManager">插件管理器。</param>
    /// <param name="chat">聊天栏服务。</param>
    /// <param name="framework">框架更新服务。</param>
    [ServiceManager.ServiceConstructor]
    public PluginManagementCommandHandler
    (
        CommandManager cmd,
        ProfileManager profileManager,
        PluginManager  pluginManager,
        ChatGui        chat,
        Framework      framework
    )
    {
        this.cmd            = cmd;
        this.profileManager = profileManager;
        this.pluginManager  = pluginManager;
        this.chat           = chat;
        this.framework      = framework;

        this.cmd.AddHandler
        (
            COMMAND_SWITCH_PROFILE,
            new CommandInfo(this.OnSwitchProfile)
            {
                HelpMessage = "切换插件方案。用法：/xlprofile \"方案名\"（留空则切回默认方案）。",
                ShowInHelp  = true
            }
        );

        this.cmd.AddHandler
        (
            COMMAND_ENABLE_FOLDER,
            new CommandInfo((_, args) => this.OnFolderCommand(args, PluginCommandOperation.Enable))
            {
                HelpMessage = "启用指定文件夹中的全部插件。用法：/xlenablefolder \"文件夹名\"。",
                ShowInHelp  = true
            }
        );

        this.cmd.AddHandler
        (
            COMMAND_DISABLE_FOLDER,
            new CommandInfo((_, args) => this.OnFolderCommand(args, PluginCommandOperation.Disable))
            {
                HelpMessage = "禁用指定文件夹中的全部插件。用法：/xldisablefolder \"文件夹名\"。",
                ShowInHelp  = true
            }
        );

        this.cmd.AddHandler
        (
            COMMAND_TOGGLE_FOLDER,
            new CommandInfo((_, args) => this.OnFolderCommand(args, PluginCommandOperation.Toggle))
            {
                HelpMessage = "切换指定文件夹中全部插件的启用状态。用法：/xltogglefolder \"文件夹名\"。",
                ShowInHelp  = true
            }
        );

        this.cmd.AddHandler
        (
            COMMAND_ENABLE_PLUGIN,
            new CommandInfo((_, args) => this.OnPluginCommand(args, PluginCommandOperation.Enable))
            {
                HelpMessage = "启用插件。用法：/xlenableplugin \"插件名\"。",
                ShowInHelp  = true
            }
        );

        this.cmd.AddHandler
        (
            COMMAND_DISABLE_PLUGIN,
            new CommandInfo((_, args) => this.OnPluginCommand(args, PluginCommandOperation.Disable))
            {
                HelpMessage = "禁用插件。用法：/xldisableplugin \"插件名\"。",
                ShowInHelp  = true
            }
        );

        this.cmd.AddHandler
        (
            COMMAND_TOGGLE_PLUGIN,
            new CommandInfo((_, args) => this.OnPluginCommand(args, PluginCommandOperation.Toggle))
            {
                HelpMessage = "切换插件启用状态。用法：/xltoggleplugin \"插件名\"。",
                ShowInHelp  = true
            }
        );

        this.cmd.AddHandler
        (
            COMMAND_ENABLE_PLUGIN_TEMP,
            new CommandInfo((_, args) => this.OnPluginCommand(args, PluginCommandOperation.EnableEphemeral))
            {
                HelpMessage = "临时启用插件，不修改当前方案。用法：/xlenableplugintemp \"插件名\"。",
                ShowInHelp  = true
            }
        );

        this.cmd.AddHandler
        (
            COMMAND_DISABLE_PLUGIN_TEMP,
            new CommandInfo((_, args) => this.OnPluginCommand(args, PluginCommandOperation.DisableEphemeral))
            {
                HelpMessage = "临时禁用插件，不修改当前方案。用法：/xldisableplugintemp \"插件名\"。",
                ShowInHelp  = true
            }
        );

        this.cmd.AddHandler
        (
            COMMAND_TOGGLE_PLUGIN_TEMP,
            new CommandInfo((_, args) => this.OnPluginCommand(args, PluginCommandOperation.ToggleEphemeral))
            {
                HelpMessage = "临时切换插件启用状态，不修改当前方案。用法：/xltoggleplugintemp \"插件名\"。",
                ShowInHelp  = true
            }
        );

        // 旧版合集指令，保留以兼容已有的宏
        foreach (var (command, operation) in LegacyCollectionCommands)
        {
            this.cmd.AddHandler
            (
                command,
                new CommandInfo((_, args) => this.OnLegacyCollectionCommand(args, operation))
                {
                    ShowInHelp = false
                }
            );
        }

        this.framework.Update += this.FrameworkOnUpdate;
    }

    /// <inheritdoc/>
    void IInternalDisposableService.DisposeService()
    {
        this.cmd.RemoveHandler(COMMAND_TOGGLE_PLUGIN_TEMP);
        this.cmd.RemoveHandler(COMMAND_DISABLE_PLUGIN_TEMP);
        this.cmd.RemoveHandler(COMMAND_ENABLE_PLUGIN_TEMP);
        this.cmd.RemoveHandler(COMMAND_TOGGLE_PLUGIN);
        this.cmd.RemoveHandler(COMMAND_DISABLE_PLUGIN);
        this.cmd.RemoveHandler(COMMAND_ENABLE_PLUGIN);
        this.cmd.RemoveHandler(COMMAND_TOGGLE_FOLDER);
        this.cmd.RemoveHandler(COMMAND_DISABLE_FOLDER);
        this.cmd.RemoveHandler(COMMAND_ENABLE_FOLDER);
        this.cmd.RemoveHandler(COMMAND_SWITCH_PROFILE);

        foreach (var (command, _) in LegacyCollectionCommands)
            this.cmd.RemoveHandler(command);

        this.framework.Update -= this.FrameworkOnUpdate;
    }

    private void HandleProfileSwitch(Guid targetProfileGUID, string profileName)
    {
        this.chat.Print($"正在切换到方案“{profileName}”……");

        Task.Run(() => this.profileManager.SwitchProfileAsync(targetProfileGUID, "Command"))
            .ContinueWith
            (t =>
                {
                    if (!t.IsCompletedSuccessfully)
                    {
                        if (t.Exception != null)
                            Log.Error(t.Exception, "Could not switch profile through command");

                        this.chat.PrintError("切换方案失败，请检查日志。");
                        return;
                    }

                    var result = t.Result;

                    if (result.Failed > 0 || result.Skipped > 0)
                    {
                        var message = $"切换到了方案“{profileName}”（成功{result.Succeeded}个，跳过{result.Skipped}个，失败{result.Failed}个）。";
                        if (result.Failed > 0)
                            this.chat.PrintError(message);
                        else
                            this.chat.Print(message);
                    }
                    else
                        this.chat.Print($"切换到了方案“{profileName}”。");
                }
            );
    }

    private void HandleFolderOperation(Guid folderGUID, PluginCommandOperation operation)
    {
        var folder = this.profileManager.FindFolder(folderGUID);
        if (folder == null)
            return;

        bool enable;

        switch (operation)
        {
            case PluginCommandOperation.Enable:
                enable = true;
                break;
            case PluginCommandOperation.Disable:
                enable = false;
                break;
            case PluginCommandOperation.Toggle:
                var (installedByID, installedByInternalName) = ProfileManager.BuildInstalledLookups(this.pluginManager.InstalledPlugins);
                var resolved = folder.GetEntriesSnapshot()
                                     .Select(e => ProfileManager.ResolveInstalledPlugin(e.WorkingPluginID, e.InternalName, installedByID, installedByInternalName))
                                     .Where(p => p != null)
                                     .ToArray();
                var allLoaded = resolved.Length > 0 && resolved.All(p => p!.IsLoaded);
                enable = !allLoaded;
                break;
            default:
                return;
        }

        this.chat.Print
        (
            enable ?
                $"正在启用文件夹“{folder.Name}”中的插件……" :
                $"正在禁用文件夹“{folder.Name}”中的插件……"
        );

        Task.Run(() => this.profileManager.SetFolderPluginsEnabledAsync(folder, enable, "Command"))
            .ContinueWith
            (t =>
                {
                    if (!t.IsCompletedSuccessfully)
                    {
                        if (t.Exception != null)
                            Log.Error(t.Exception, "Could not apply folder operation through command");

                        this.chat.PrintError("批量操作文件夹失败，请检查日志。");
                        return;
                    }

                    var result = t.Result;

                    if (result.Failed > 0 || result.Skipped > 0)
                    {
                        var actionText = enable ?
                                             "启用" :
                                             "禁用";
                        var message = $"文件夹“{folder.Name}”{actionText}完成（成功{result.Succeeded}个，跳过{result.Skipped}个，失败{result.Failed}个）。";
                        if (result.Failed > 0)
                            this.chat.PrintError(message);
                        else
                            this.chat.Print(message);
                    }
                    else
                        this.chat.Print($"{(enable ? "启用" : "禁用")}了文件夹“{folder.Name}”中的插件。");
                }
            );
    }

    private bool HandlePluginOperation(Guid workingPluginID, PluginCommandOperation operation)
    {
        var plugin = this.pluginManager.InstalledPlugins.FirstOrDefault(x => x.EffectiveWorkingPluginId == workingPluginID);
        if (plugin == null)
            return true;

        switch (plugin.State)
        {
            case PluginState.LoadError or PluginState.UnloadError:
                this.chat.Print($"插件“{plugin.Name}”此前加载或卸载失败，未继续执行。");
                return true;

            case PluginState.Loading or PluginState.Unloading:
                return false;
        }

        operation = operation switch
        {
            PluginCommandOperation.Toggle => plugin.IsLoaded ?
                                                 PluginCommandOperation.Disable :
                                                 PluginCommandOperation.Enable,
            PluginCommandOperation.ToggleEphemeral => plugin.IsLoaded ?
                                                          PluginCommandOperation.DisableEphemeral :
                                                          PluginCommandOperation.EnableEphemeral,
            _ => operation
        };

        switch (plugin.State)
        {
            case PluginState.Loaded when operation == PluginCommandOperation.Enable:
                this.chat.Print($"插件“{plugin.Name}”当前处于启用状态。");
                return true;

            case PluginState.Unloaded when operation == PluginCommandOperation.Disable:
                this.chat.Print($"插件“{plugin.Name}”当前处于禁用状态。");
                return true;
        }

        switch (operation)
        {
            case PluginCommandOperation.Enable:
            case PluginCommandOperation.EnableEphemeral:
                this.chat.Print($"正在启用插件“{plugin.Name}”……");
                Task.Run
                    (async () =>
                        {
                            var previousWant = false;

                            if (operation == PluginCommandOperation.Enable)
                            {
                                previousWant = this.profileManager.GetWantStateFast(plugin.EffectiveWorkingPluginId);
                                await this.profileManager.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, true)
                                          .ConfigureAwait(false);
                            }

                            var applied = await this.pluginManager.ApplyPluginRunningStateAsync(plugin, true, PluginLoadReason.Installer).ConfigureAwait(false);

                            if (!applied && operation == PluginCommandOperation.Enable && !previousWant)
                            {
                                await this.profileManager.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, false)
                                          .ConfigureAwait(false);
                            }

                            return applied;
                        }
                    )
                    .ContinueWith
                    (t => Continuation
                     (
                         t,
                         $"启用了插件“{plugin.Name}”。",
                         $"插件“{plugin.Name}”正忙，请稍后重试。",
                         $"启用插件“{plugin.Name}”失败，请检查日志。"
                     )
                    );
                break;

            case PluginCommandOperation.Disable:
            case PluginCommandOperation.DisableEphemeral:
                this.chat.Print($"正在禁用插件“{plugin.Name}”……");
                Task.Run
                    (async () =>
                        {
                            var applied = await this.pluginManager.ApplyPluginRunningStateAsync(plugin, false, PluginLoadReason.Installer).ConfigureAwait(false);

                            if (applied && operation == PluginCommandOperation.Disable)
                            {
                                await this.profileManager.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, false)
                                          .ConfigureAwait(false);
                            }

                            return applied;
                        }
                    )
                    .ContinueWith
                    (t => Continuation
                     (
                         t,
                         $"禁用了插件“{plugin.Name}”。",
                         $"插件“{plugin.Name}”正忙，请稍后重试。",
                         $"禁用插件“{plugin.Name}”失败，请检查日志。"
                     )
                    );
                break;
        }

        return true;

        void Continuation(Task<bool> t, string onSuccess, string onBusy, string onError)
        {
            if (!t.IsCompletedSuccessfully)
            {
                if (t.Exception != null)
                    Log.Error(t.Exception, "Plugin command operation failed for plugin {PluginName}", plugin.Name);

                this.chat.PrintError(onError);
                return;
            }

            if (!t.Result)
            {
                this.chat.PrintError(onBusy);
                return;
            }

            this.chat.Print(onSuccess);
        }
    }

    private void FrameworkOnUpdate(IFramework framework1)
    {
        if (this.profileManager.IsBusy || this.commandQueue.Count == 0)
            return;

        var op     = this.commandQueue[0];
        var remove = true;

        switch (op.Target)
        {
            case PluginTarget pluginTarget:
                remove = this.HandlePluginOperation(pluginTarget.WorkingPluginID, op.Operation);
                break;
            case ProfileTarget profileTarget:
                this.HandleProfileSwitch(profileTarget.ProfileGUID, profileTarget.ProfileName);
                break;
            case FolderTarget folderTarget:
                this.HandleFolderOperation(folderTarget.FolderGUID, op.Operation);
                break;
        }

        if (remove)
            this.commandQueue.RemoveAt(0);
    }

    private void OnSwitchProfile(string command, string arguments)
    {
        var name = arguments.Replace("\"", string.Empty).Trim();
        var target = string.IsNullOrEmpty(name) ?
                         this.profileManager.FindProfile(ProfileManager.DefaultProfileGUID) :
                         this.profileManager.Profiles.FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));

        if (target == null)
        {
            this.chat.PrintError($"未找到方案“{name}”。");
            return;
        }

        this.QueueProfileSwitch(target);
    }

    private void QueueProfileSwitch(PluginProfile target)
    {
        this.commandQueue.RemoveAll(x => x.Target is ProfileTarget);
        this.commandQueue.Add((new ProfileTarget(target.GUID, target.Name), PluginCommandOperation.Switch));
    }

    private void OnLegacyCollectionCommand(string arguments, PluginCommandOperation operation)
    {
        var name   = arguments.Replace("\"", string.Empty).Trim();
        var folder = this.profileManager.Folders.FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));

        // 含禁用项的旧合集会同时迁移为共用 GUID 的文件夹与方案，其中只有方案保留了禁用项
        var profile = folder != null ?
                          this.profileManager.FindProfile(folder.GUID) :
                          this.profileManager.Profiles.FirstOrDefault(x => !x.IsDefault && string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));

        if (profile == null)
        {
            if (folder == null)
                this.chat.PrintError($"未找到由合集“{name}”迁移的方案或文件夹。");
            else
                this.OnFolderCommand(arguments, operation);
            return;
        }

        var isActive = this.profileManager.ActiveProfileGUID == profile.GUID;
        var activate = operation == PluginCommandOperation.Enable || (operation == PluginCommandOperation.Toggle && !isActive);

        if (activate)
            this.QueueProfileSwitch(profile);
        else if (isActive && this.profileManager.FindProfile(ProfileManager.DefaultProfileGUID) is { } defaultProfile)
            this.QueueProfileSwitch(defaultProfile);
        else
            this.chat.Print($"方案“{profile.Name}”当前未在使用。");
    }

    private void OnFolderCommand(string arguments, PluginCommandOperation operation)
    {
        var name   = arguments.Replace("\"", string.Empty).Trim();
        var folder = this.profileManager.Folders.FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));

        if (folder == null)
        {
            this.chat.PrintError($"未找到文件夹“{name}”。");
            return;
        }

        var target = new FolderTarget(folder.GUID);
        this.commandQueue.RemoveAll(x => x.Target == target);
        this.commandQueue.Add((target, operation));
    }

    private void OnPluginCommand(string arguments, PluginCommandOperation operation)
    {
        var name = arguments.Replace("\"", string.Empty).Trim();
        var plugin = this.pluginManager.InstalledPlugins.FirstOrDefault
            (x => x.InternalName == name || x.Name.Equals(name, StringComparison.CurrentCultureIgnoreCase));

        if (plugin == null)
        {
            this.chat.PrintError($"未找到插件“{name}”。");
            return;
        }

        var target = new PluginTarget(plugin.EffectiveWorkingPluginId);
        this.commandQueue.RemoveAll(x => x.Target == target);
        this.commandQueue.Add((target, operation));
    }

    private enum PluginCommandOperation
    {
        Switch,
        Enable,
        EnableEphemeral,
        Disable,
        DisableEphemeral,
        Toggle,
        ToggleEphemeral
    }

    private abstract record Target;

    private sealed record PluginTarget
    (
        Guid WorkingPluginID
    ) : Target;

    private sealed record ProfileTarget
    (
        Guid   ProfileGUID,
        string ProfileName
    ) : Target;

    private sealed record FolderTarget
    (
        Guid FolderGUID
    ) : Target;

    #region 常量

    private static readonly (string Command, PluginCommandOperation Operation)[] LegacyCollectionCommands =
    [
        ("/xlenablecollection", PluginCommandOperation.Enable),
        ("/xldisablecollection", PluginCommandOperation.Disable),
        ("/xltogglecollection", PluginCommandOperation.Toggle),
        ("/xlenableprofile", PluginCommandOperation.Enable),
        ("/xldisableprofile", PluginCommandOperation.Disable),
        ("/xltoggleprofile", PluginCommandOperation.Toggle)
    ];

    public const string COMMAND_SWITCH_PROFILE      = "/xlprofile";
    public const string COMMAND_ENABLE_FOLDER       = "/xlenablefolder";
    public const string COMMAND_DISABLE_FOLDER      = "/xldisablefolder";
    public const string COMMAND_TOGGLE_FOLDER       = "/xltogglefolder";
    public const string COMMAND_ENABLE_PLUGIN       = "/xlenableplugin";
    public const string COMMAND_DISABLE_PLUGIN      = "/xldisableplugin";
    public const string COMMAND_TOGGLE_PLUGIN       = "/xltoggleplugin";
    public const string COMMAND_ENABLE_PLUGIN_TEMP  = "/xlenableplugintemp";
    public const string COMMAND_DISABLE_PLUGIN_TEMP = "/xldisableplugintemp";
    public const string COMMAND_TOGGLE_PLUGIN_TEMP  = "/xltoggleplugintemp";

    #endregion
}
