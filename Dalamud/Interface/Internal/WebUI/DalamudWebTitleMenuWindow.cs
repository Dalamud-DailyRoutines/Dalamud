using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;

using Dalamud.Configuration.Internal;
using Dalamud.Console;
using Dalamud.Game;
using Dalamud.Game.ClientState;
using Dalamud.Game.Gui;
using Dalamud.Interface.WebView;
using Dalamud.Interface.Windowing;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Services;
using Dalamud.Utility;

using FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Built-in WebView Title Screen Menu (<c>#titlemenu</c>) replacing <see cref="Windows.TitleScreenMenuWindow"/>.
/// </summary>
internal sealed unsafe class DalamudWebTitleMenuWindow : IDisposable
{
    private static readonly long PushIntervalTicks = Stopwatch.Frequency / 2;

    private readonly Dalamud              dalamud;
    private readonly ClientState          clientState;
    private readonly DalamudConfiguration configuration;
    private readonly DalamudWebUiHost     webUiHost;
    private readonly Localization         localization;
    private readonly Framework            framework;
    private readonly GameGui              gameGui;
    private readonly TitleScreenMenu      titleScreenMenu;
    private readonly IConsoleVariable<bool> showTsm;

    private IWebWindow? webWindow;
    private long        lastPushTs;
    private int         forcePushFlag = 1;
    private string      lastSnapshotSig = string.Empty;
    private bool        disposed;

    public DalamudWebTitleMenuWindow(
        Dalamud              dalamud,
        ClientState          clientState,
        DalamudConfiguration configuration,
        DalamudWebUiHost     webUiHost,
        Localization         localization,
        Framework            framework,
        GameGui              gameGui,
        TitleScreenMenu      titleScreenMenu,
        ConsoleManager       consoleManager)
    {
        this.dalamud         = dalamud;
        this.clientState     = clientState;
        this.configuration   = configuration;
        this.webUiHost       = webUiHost;
        this.localization    = localization;
        this.framework       = framework;
        this.gameGui         = gameGui;
        this.titleScreenMenu = titleScreenMenu;
        this.showTsm         = consoleManager.AddVariable("dalamud.show_tsm", "显示标题界面菜单", true);

        this.titleScreenMenu.EntryListChange  += this.OnEntriesChanged;
        this.localization.LocalizationChanged += this.OnLocalizationChanged;
        this.framework.Update                 += this.OnFrameworkUpdate;
    }

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.framework.Update                 -= this.OnFrameworkUpdate;
        this.titleScreenMenu.EntryListChange  -= this.OnEntriesChanged;
        this.localization.LocalizationChanged -= this.OnLocalizationChanged;
        this.webWindow?.Dispose();
        this.webWindow = null;
    }

    private void OnFrameworkUpdate(IFramework _)
    {
        if (this.disposed)
            return;

        var shouldShow = !this.clientState.IsLoggedIn &&
                         !this.configuration.UseLegacyUi &&
                         this.configuration.ShowTsm &&
                         this.showTsm.Value &&
                         this.IsTitleMenuReady();

        if (!shouldShow)
        {
            if (this.webWindow is { } hiddenWin)
            {
                if (hiddenWin.IsOpen)
                    hiddenWin.IsOpen = false;
                if (this.clientState.IsLoggedIn && !hiddenWin.IsDormant)
                    hiddenWin.ReclaimSurface();
            }
            return;
        }

        if (!this.EnsureWindowCreated() || this.webWindow is not { } win)
            return;
        if (!win.IsOpen)
        {
            win.Position = new Vector2(16f, 180f);
            win.IsOpen   = true;
            Interlocked.Exchange(ref this.forcePushFlag, 1);
        }

        var now   = Stopwatch.GetTimestamp();
        var force = Volatile.Read(ref this.forcePushFlag) != 0;
        if (!win.IsVisible || (!force && now - this.lastPushTs < PushIntervalTicks))
            return;

        this.lastPushTs = now;
        Interlocked.Exchange(ref this.forcePushFlag, 0);
        this.PushState(win, force);
    }

    internal void SyncCoreContext() => this.PushLanguageContext();

    private bool IsTitleMenuReady()
    {
        if (!this.gameGui.GetAddonByName("CharaSelect"u8, 1).IsNull ||
            !this.gameGui.GetAddonByName("CharaMake"u8, 1).IsNull ||
            !this.gameGui.GetAddonByName("TitleDCWorldMap"u8, 1).IsNull)
        {
            return false;
        }

        if (this.IsAddonVisible("Logo") || this.IsAddonVisible("TitleConnect") || this.IsAddonVisible("NowLoading"))
            return false;

        var ptr   = this.gameGui.GetAddonByName("_TitleMenu", 1);
        var addon = (AtkUnitBase*)ptr.Address;
        return addon != null && addon->IsVisible && addon->IsReady;
    }

    private bool IsAddonVisible(string name)
    {
        var ptr   = this.gameGui.GetAddonByName(name, 1);
        var addon = (AtkUnitBase*)ptr.Address;
        return addon != null && addon->IsVisible;
    }

    private bool EnsureWindowCreated()
    {
        if (this.webWindow is not null)
            return true;

        var win = this.webUiHost.CreateCoreWindow(new CoreWindowOptions(
            Title: "Dalamud Title Menu###DalamudCoreTitleMenu",
            Route: "titlemenu",
            InitialSize: new Vector2(320f, 440f))
        {
            SizeConstraints = new WindowSizeConstraints
            {
                MinimumSize = new Vector2(260f, 160f),
                MaximumSize = new Vector2(560f, 760f),
            },
            RememberLayout       = false,
            RespectCloseHotkey   = false,
            AllowResize          = false,
            AllowBackgroundBlur  = false,
            IsClickthrough       = true,
            IsTopMost            = false,
            DisableFadeInFadeOut = true,
        });

        if (win is null)
            return false;

        win.Position = new Vector2(16f, 180f);
        win.VisibilityChanged += visible =>
        {
            win.IsAudioMuted = !visible;
            if (visible)
                Interlocked.Exchange(ref this.forcePushFlag, 1);
        };
        win.Ready += () =>
        {
            this.PushLanguageContext();
            Interlocked.Exchange(ref this.forcePushFlag, 1);
        };

        this.RegisterBridgeHandlers(win);
        this.PushLanguageContext();
        this.webWindow = win;
        return true;
    }

    private void RegisterBridgeHandlers(IWebWindow win)
    {
        var bridge = win.Bridge;

        bridge.RegisterCommand("titlemenu.trigger", payload =>
        {
            var idText = WebUiBridgeJson.ReadString(payload, "id");
            if (Guid.TryParse(idText, out var id))
            {
                this.framework.RunOnTick(() =>
                {
                    var match = this.titleScreenMenu.PluginEntries.FirstOrDefault(e => e.Id == id);
                    match?.Trigger();
                });
            }

            return new { ok = true };
        });

        bridge.RegisterCommand("titlemenu.openHub", _ =>
        {
            this.framework.RunOnTick(() => Service<DalamudInterface>.GetNullable()?.OpenPluginInstaller());
            return new { ok = true };
        });

        bridge.RegisterCommand("titlemenu.openSettings", _ =>
        {
            this.framework.RunOnTick(() => Service<DalamudInterface>.GetNullable()?.OpenSettings());
            return new { ok = true };
        });

        bridge.RegisterCommand("titlemenu.openLog", _ =>
        {
            this.framework.RunOnTick(() => Service<DalamudInterface>.GetNullable()?.OpenLogWindow());
            return new { ok = true };
        });

        bridge.RegisterCommand("titlemenu.openDiagnostics", _ =>
        {
            this.framework.RunOnTick(() => Service<DalamudInterface>.GetNullable()?.OpenPluginStats());
            return new { ok = true };
        });
    }

    private void PushState(IWebWindow win, bool force)
    {
        var pm = Service<PluginManager>.GetNullable();
        var entries = this.titleScreenMenu.PluginEntries
                          .Where(e => e.IsShowConditionSatisfied())
                          .Select(e => new TitleMenuEntryDto(e.Id.ToString(), e.Name, e.IsInternal))
                          .ToList();

        var loadedCount = 0;
        if (pm is not null)
        {
            using (pm.GetSyncScope())
                loadedCount = pm.InstalledPlugins.Count(p => p.IsLoaded);
        }

        var dalamudVer = Versioning.GetScmVersion();
        var gameVer    = this.dalamud.StartInfo.GameVersion?.ToString() ?? "?";
        var entryKey   = string.Join(';', entries.Select(e => $"{e.Id}:{e.Name}:{e.IsInternal}"));
        var sig        = $"{dalamudVer}|{gameVer}|{loadedCount}|{entryKey}";
        if (!force && sig == this.lastSnapshotSig)
            return;

        this.lastSnapshotSig = sig;
        var state = new TitleMenuSnapshot(
            DalamudVersion: dalamudVer,
            GameVersion: gameVer,
            LoadedPluginCount: loadedCount,
            Entries: entries);

        win.Bridge.SetState("titlemenu.state", state);
    }

    private void OnEntriesChanged() => Interlocked.Exchange(ref this.forcePushFlag, 1);

    private void OnLocalizationChanged(string _) => this.PushLanguageContext();

    private void PushLanguageContext() =>
        DalamudWebUiHost.PushCoreContext(this.webWindow, this.localization, this.configuration);

    private sealed record TitleMenuSnapshot(
        [property: JsonPropertyName("dalamudVersion")]    string                          DalamudVersion,
        [property: JsonPropertyName("gameVersion")]       string                          GameVersion,
        [property: JsonPropertyName("loadedPluginCount")] int                             LoadedPluginCount,
        [property: JsonPropertyName("entries")]           IReadOnlyList<TitleMenuEntryDto> Entries);

    private sealed record TitleMenuEntryDto(
        [property: JsonPropertyName("id")]         string Id,
        [property: JsonPropertyName("name")]       string Name,
        [property: JsonPropertyName("isInternal")] bool   IsInternal);
}
