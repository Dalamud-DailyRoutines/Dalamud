using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
///     插件详情面板：头部与主要操作固定在顶部，其余内容随面板滚动。
/// </summary>
internal sealed class PluginDetailPane
{
    private readonly CatalogQueryService         catalog;
    private readonly PluginOperationService      operations;
    private readonly PluginPreferenceService     preferences;
    private readonly AutoUpdatePreferenceService autoUpdate;
    private readonly PluginHostService           host;
    private readonly PluginImageCache            imageCache;
    private readonly DalamudConfiguration        configuration;
    private readonly PluginActions               actions;

    private string?   lastPluginKey;
    private bool      resetScrollPending;
    private string?   activeScreenshotPopupID;
    private DetailTab activeTab;

    /// <summary>
    ///     Initializes a new instance of the <see cref="PluginDetailPane" /> class.
    /// </summary>
    /// <param name="catalog">插件目录查询服务。</param>
    /// <param name="operations">插件操作服务。</param>
    /// <param name="preferences">插件偏好服务。</param>
    /// <param name="autoUpdate">自动更新偏好服务。</param>
    /// <param name="host">宿主交互服务。</param>
    /// <param name="imageCache">插件图标与截图缓存。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="actions">插件操作。</param>
    public PluginDetailPane
    (
        CatalogQueryService         catalog,
        PluginOperationService      operations,
        PluginPreferenceService     preferences,
        AutoUpdatePreferenceService autoUpdate,
        PluginHostService           host,
        PluginImageCache            imageCache,
        DalamudConfiguration        configuration,
        PluginActions               actions
    )
    {
        this.catalog       = catalog     ?? throw new ArgumentNullException(nameof(catalog));
        this.operations    = operations  ?? throw new ArgumentNullException(nameof(operations));
        this.preferences   = preferences ?? throw new ArgumentNullException(nameof(preferences));
        this.autoUpdate    = autoUpdate  ?? throw new ArgumentNullException(nameof(autoUpdate));
        this.host          = host        ?? throw new ArgumentNullException(nameof(host));
        this.imageCache    = imageCache;
        this.configuration = configuration;
        this.actions       = actions;
    }

    /// <summary>
    ///     绘制插件详情面板。
    /// </summary>
    /// <param name="selectedPluginKey">当前选中的插件键；为空时不绘制。</param>
    /// <param name="isNarrowMode">是否处于窄窗口单页详情模式。</param>
    /// <param name="onCloseRequested">返回列表或关闭详情时的回调。</param>
    /// <param name="operationsByPluginKey">按插件键索引的操作快照。</param>
    /// <param name="busyLockKeys">有进行中操作的锁键集合。</param>
    public void Draw
    (
        string?                                              selectedPluginKey,
        bool                                                 isNarrowMode,
        Action                                               onCloseRequested,
        IReadOnlyDictionary<string, PluginOperationSnapshot> operationsByPluginKey,
        IReadOnlySet<string>                                 busyLockKeys
    )
    {
        if (string.IsNullOrEmpty(selectedPluginKey))
        {
            lastPluginKey = null;
            activeTab     = DetailTab.Overview;
            return;
        }

        if (isNarrowMode)
        {
            if (InstallerWidgets.Button("##detail_back", "返回列表", ButtonKind.Ghost, FontAwesomeIcon.ArrowLeft))
                onCloseRequested();
            ImGuiHelpers.ScaledDummy(2f);
        }

        var detail = catalog.GetPluginDetail(selectedPluginKey);

        if (detail == null)
        {
            if (InstallerWidgets.EmptyState(FontAwesomeIcon.QuestionCircle, "找不到此插件", "插件可能被删除了，或所属仓库尚未加载。", "关闭详情"))
                onCloseRequested();
            return;
        }

        if (!string.Equals(lastPluginKey, selectedPluginKey, StringComparison.Ordinal))
        {
            lastPluginKey           = selectedPluginKey;
            resetScrollPending      = true;
            activeScreenshotPopupID = null;
        }

        if (detail.Commands.Count == 0 && activeTab == DetailTab.Commands)
            activeTab = DetailTab.Overview;

        if (!detail.Summary.IsInstalled && activeTab == DetailTab.Settings)
            activeTab = DetailTab.Overview;

        using var detailId = ImRaii.PushId(selectedPluginKey);
        var       row      = detail.Summary;
        operationsByPluginKey.TryGetValue(row.PluginKey, out var operation);
        var isBusy = busyLockKeys.Contains(row.LockKey);

        DrawHeader
        (
            detail,
            isBusy,
            isNarrowMode ?
                null :
                onCloseRequested
        );
        ImGuiHelpers.ScaledDummy(8f);
        DrawPrimaryActions(detail, isBusy);
        ImGuiHelpers.ScaledDummy(4f);
        DrawTabs(detail);
        ImGuiHelpers.ScaledDummy(6f);

        using var scrollChild = ImRaii.Child("##XlInstallerDetailScroll"u8, new Vector2(-1, -1), false);
        if (!scrollChild)
            return;

        // 仅在切换插件或标签页时回到顶部，后台刷新时保持阅读位置
        if (resetScrollPending)
        {
            ImGui.SetScrollY(0f);
            resetScrollPending = false;
        }

        switch (activeTab)
        {
            case DetailTab.Overview:
                DrawOverview(detail, operation, isBusy);
                break;
            case DetailTab.Commands:
                DrawCommands(detail);
                break;
            case DetailTab.Settings:
                DrawSettings(detail);
                break;
            case DetailTab.Information:
                DrawInformation(detail);
                break;
        }

        ImGuiHelpers.ScaledDummy(8f);
    }

    private void DrawTabs(PluginDetail detail)
    {
        var scale    = InstallerTheme.Scale;
        var start    = ImGui.GetCursorScreenPos();
        var width    = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var height   = InstallerTheme.ControlHeight;
        var drawList = ImGui.GetWindowDrawList();

        drawList.AddRectFilled
        (
            start with
            {
                Y = start.Y + height - 1f
            },
            start + new Vector2(width, height),
            InstallerTheme.U32(InstallerTheme.Divider)
        );

        var x = start.X;
        DrawTab(DetailTab.Overview, "概览", null);
        if (detail.Commands.Count > 0)
            DrawTab(DetailTab.Commands, "指令", detail.Commands.Count.ToString());
        if (detail.Summary.IsInstalled)
            DrawTab(DetailTab.Settings, "设置", null);
        DrawTab(DetailTab.Information, "信息", null);

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, height));

        return;

        void DrawTab(DetailTab tab, string label, string? count)
        {
            var padX   = 10f * scale;
            var labelW = ImGui.CalcTextSize(label).X;
            var countW = count != null ?
                             ImGui.CalcTextSize(count).X + (5f * scale) :
                             0f;
            var tabW = labelW + countW + (padX * 2f);
            var tabMin = start with
            {
                X = x
            };
            var tabMax = tabMin + new Vector2(tabW, height);

            ImGui.SetCursorScreenPos(tabMin);

            if (ImGui.InvisibleButton($"##tab_{(int)tab}", new Vector2(tabW, height)) && activeTab != tab)
            {
                activeTab          = tab;
                resetScrollPending = true;
            }

            var isSelected = activeTab == tab;
            var isHovered  = ImGui.IsItemHovered();

            if (isHovered)
            {
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);

                if (!isSelected)
                {
                    drawList.AddRectFilled
                    (
                        tabMin + new Vector2(0f, 2f * scale),
                        tabMax - new Vector2(0f, 3f * scale),
                        InstallerTheme.U32(InstallerTheme.RowHover),
                        InstallerTheme.Rounding
                    );
                }
            }

            var textY = tabMin.Y + ((height - ImGui.GetTextLineHeight()) * 0.5f);
            var textColor = isSelected || isHovered ?
                                InstallerTheme.Text :
                                InstallerTheme.TextSecondary;
            drawList.AddText(new Vector2(tabMin.X + padX, textY), InstallerTheme.U32(textColor), label);

            if (count != null)
            {
                var countColor = isSelected ?
                                     InstallerTheme.AccentText :
                                     InstallerTheme.TextMuted;
                drawList.AddText(new Vector2(tabMin.X + padX + labelW + (5f * scale), textY), InstallerTheme.U32(countColor), count);
            }

            if (isSelected)
            {
                var barH = 2f * scale;
                drawList.AddRectFilled
                (
                    new Vector2(tabMin.X + (4f * scale), tabMax.Y - barH),
                    tabMax with
                    {
                        X = tabMax.X - (4f * scale)
                    },
                    InstallerTheme.U32(InstallerTheme.AccentText),
                    barH * 0.5f
                );
            }

            x += tabW + (2f * scale);
        }
    }

    private void DrawOverview(PluginDetail detail, PluginOperationSnapshot? operation, bool isBusy)
    {
        var row        = detail.Summary;
        var hasContent = false;

        if (operation != null && (operation.Stage == PluginOperationStage.Failed || OperationBarView.IsActiveStage(operation.Stage)))
        {
            DrawOperation(operation);
            hasContent = true;
        }

        if (!string.IsNullOrEmpty(row.WarningText))
        {
            DrawWarning(detail, isBusy);
            hasContent = true;
        }

        if (!string.IsNullOrWhiteSpace(detail.AvailableUpdateChangelog) ||
            !string.IsNullOrWhiteSpace(detail.Description)              ||
            !string.IsNullOrWhiteSpace(detail.InstalledChangelog))
        {
            DrawAbout(detail);
            hasContent = true;
        }

        if ((detail.ImageURLs.Count > 0 || !string.IsNullOrWhiteSpace(row.Dip17Channel) || configuration.DevMode == true) &&
            DrawScreenshots(detail))
        {
            ImGuiHelpers.ScaledDummy(8f);
            hasContent = true;
        }

        if (!hasContent)
            InstallerWidgets.EmptyState(FontAwesomeIcon.FileAlt, "暂无简介");
    }

    private static string? GetStatusText(PluginRow row) => row.RuntimeState switch
    {
        PluginState.Loading                                             => "正在加载",
        PluginState.Unloading                                           => "正在卸载",
        PluginState.LoadError or PluginState.DependencyResolutionFailed => "加载失败",
        PluginState.UnloadError                                         => "卸载失败",
        _                                                               => null
    };

    private static void DrawCommands(PluginDetail detail)
    {
        if (detail.Commands.Count == 0)
            return;

        var scale    = InstallerTheme.Scale;
        var availW   = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var drawList = ImGui.GetWindowDrawList();
        var padX     = 6f * scale;
        var padY     = 2f * scale;
        var rounding = MathF.Min(InstallerTheme.Rounding, 4f * scale);

        for (var i = 0; i < detail.Commands.Count; i++)
        {
            var command = detail.Commands[i];
            if (string.IsNullOrEmpty(command.Command))
                continue;

            using var id = ImRaii.PushId(i);

            var fitted   = InstallerText.Fit(command.Command, MathF.Max(1f, availW - (padX * 2f)));
            var chipPos  = ImGui.GetCursorScreenPos();
            var chipSize = new Vector2(fitted.Width + (padX * 2f), ImGui.GetTextLineHeight() + (padY * 2f));
            var clicked  = ImGui.InvisibleButton("##cmd", chipSize);
            var hovered  = ImGui.IsItemHovered();

            drawList.AddRectFilled
            (
                chipPos,
                chipPos + chipSize,
                InstallerTheme.U32
                (
                    InstallerTheme.AccentText with
                    {
                        W = hovered ?
                                0.22f :
                                0.12f
                    }
                ),
                rounding
            );
            drawList.AddText(chipPos + new Vector2(padX, padY), InstallerTheme.U32(InstallerTheme.AccentText), fitted.Text ?? string.Empty);

            if (hovered)
            {
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                ImGui.SetTooltip
                (
                    fitted.IsTruncated ?
                        $"{command.Command}\n点击复制" :
                        "点击复制"
                );
            }

            if (clicked)
                InstallerClipboard.Copy(command.Command, $"指令“{command.Command}”");

            if (!string.IsNullOrWhiteSpace(command.HelpMessage))
            {
                using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.TextSecondary))
                {
                    ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + availW);
                    ImGui.TextUnformatted(command.HelpMessage.Trim());
                    ImGui.PopTextWrapPos();
                }
            }

            if (i < detail.Commands.Count - 1)
                ImGuiHelpers.ScaledDummy(6f);
        }

        ImGuiHelpers.ScaledDummy(10f);
    }

    private void DrawSettings(PluginDetail detail)
    {
        var row = detail.Summary;

        if (!row.IsDev)
        {
            InstallerWidgets.SectionTitle("更新与频道");

            if (row.WorkingPluginID != Guid.Empty)
            {
                ImGui.TextColored(InstallerTheme.TextSecondary, "自动更新");
                ImGuiHelpers.ScaledDummy(2f);

                var policyIndex = row.AutoUpdateOverride switch
                {
                    AutoUpdatePreference.OptKind.AlwaysUpdate => 1,
                    AutoUpdatePreference.OptKind.NeverUpdate  => 2,
                    _                                         => 0
                };

                if (InstallerWidgets.SegmentedControl("##plugin_auto_update", policyIndex, AutoUpdateLabels, out var nextPolicy, ImGui.GetContentRegionAvail().X))
                {
                    AutoUpdatePreference.OptKind? nextKind = nextPolicy switch
                    {
                        1 => AutoUpdatePreference.OptKind.AlwaysUpdate,
                        2 => AutoUpdatePreference.OptKind.NeverUpdate,
                        _ => null
                    };
                    autoUpdate.SetPluginPreference(row.WorkingPluginID, nextKind);
                }

                ImGuiHelpers.ScaledDummy(6f);
            }

            string testingTooltip;
            if (row.IsTestingExclusive)
                testingTooltip = "该插件仅提供测试版。";
            else if (!configuration.DoPluginTest)
                testingTooltip = "需先在“插件设置”中开启“接收插件测试版”。";
            else
                testingTooltip = "优先获取该插件的测试版本。";

            var canToggleTesting = configuration.DoPluginTest && !row.IsTestingExclusive;
            if (InstallerWidgets.ToggleRow("##plugin_testing_opt_in", "接收测试版", detail.TestingOptIn, canToggleTesting, testingTooltip))
                actions.SetTestingOptIn(row, !detail.TestingOptIn);

            ImGuiHelpers.ScaledDummy(10f);
        }
        else
        {
            DrawDevSection(detail);
        }

        InstallerWidgets.SectionTitle("文件与目录");
        ImGuiHelpers.ScaledDummy(2f);

        var items = new List<DirectoryActionItem>(3);

        if (configuration.DevMode == true)
            items.Add
                (new("open_plugin_dir", "插件文件夹", FontAwesomeIcon.FolderOpen, true, null, () => host.OpenFolder(row.PluginKey, PluginFolderKind.PluginDirectory)));

        items.Add
        (
            new("open_config_file", "配置文件", FontAwesomeIcon.FileAlt, detail.HasConfigFile, "未生成", () => host.OpenFolder(row.PluginKey, PluginFolderKind.ConfigFile))
        );
        items.Add
        (
            new
            (
                "open_config_dir",
                "配置文件夹",
                FontAwesomeIcon.FolderOpen,
                detail.HasConfigDir,
                "未创建",
                () => host.OpenFolder(row.PluginKey, PluginFolderKind.ConfigDirectory)
            )
        );

        DrawDirectoryActionList(items);
        ImGuiHelpers.ScaledDummy(10f);
    }

    private static void DrawDirectoryActionList(IReadOnlyList<DirectoryActionItem> items)
    {
        if (items.Count == 0)
            return;

        var scale     = InstallerTheme.Scale;
        var start     = ImGui.GetCursorScreenPos();
        var availW    = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var rowHeight = InstallerTheme.ByDensity(34f, 30f) * scale;
        var totalH    = items.Count                        * rowHeight;
        var rounding  = InstallerTheme.Rounding;
        var drawList  = ImGui.GetWindowDrawList();

        drawList.AddRectFilled(start, start + new Vector2(availW, totalH), InstallerTheme.U32(InstallerTheme.Control), rounding);

        for (var i = 0; i < items.Count; i++)
        {
            var item = items[i];
            var rowMin = start with
            {
                Y = start.Y + (i * rowHeight)
            };
            var rowMax = rowMin + new Vector2(availW, rowHeight);

            if (i > 0)
            {
                drawList.AddLine
                (
                    rowMin with
                    {
                        X = rowMin.X + (10f * scale)
                    },
                    rowMin with
                    {
                        X = rowMax.X - (10f * scale)
                    },
                    InstallerTheme.U32(InstallerTheme.Divider),
                    1f
                );
            }

            ImGui.SetCursorScreenPos(rowMin);
            var clicked = ImGui.InvisibleButton($"##{item.ID}", new Vector2(availW, rowHeight));
            var hovered = item.Enabled && ImGui.IsItemHovered();
            var held    = item.Enabled && ImGui.IsItemActive();

            if (hovered || held)
            {
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                ImDrawFlags flags;
                if (items.Count == 1)
                    flags = ImDrawFlags.RoundCornersAll;
                else if (i == 0)
                    flags = ImDrawFlags.RoundCornersTop;
                else if (i == items.Count - 1)
                    flags = ImDrawFlags.RoundCornersBottom;
                else
                    flags = ImDrawFlags.RoundCornersNone;

                drawList.AddRectFilled
                (
                    rowMin,
                    rowMax,
                    InstallerTheme.U32
                    (
                        held ?
                            InstallerTheme.Pressed :
                            InstallerTheme.Hover
                    ),
                    rounding,
                    flags
                );
            }

            if (clicked && item.Enabled)
                item.OnClick();

            var     centerY = (rowMin.Y + rowMax.Y) * 0.5f;
            var     iconX   = rowMin.X + (16f * scale);
            Vector4 iconColor;
            if (!item.Enabled)
                iconColor = InstallerTheme.TextMuted;
            else if (hovered)
                iconColor = InstallerTheme.Text;
            else
                iconColor = InstallerTheme.TextSecondary;
            InstallerWidgets.DrawIcon(drawList, item.Icon, new Vector2(iconX, centerY), iconColor, 0.78f);

            var textX = rowMin.X + (30f                       * scale);
            var textY = centerY  - (ImGui.GetTextLineHeight() * 0.5f);
            var textColor = item.Enabled ?
                                InstallerTheme.Text :
                                InstallerTheme.TextMuted;
            drawList.AddText(new Vector2(textX, textY), InstallerTheme.U32(textColor), item.Label);

            if (item.Enabled)
            {
                var openIconX = rowMax.X - (16f * scale);
                InstallerWidgets.DrawIcon
                (
                    drawList,
                    FontAwesomeIcon.ArrowUpRightFromSquare,
                    new Vector2(openIconX, centerY),
                    hovered ?
                        InstallerTheme.Text :
                        InstallerTheme.TextMuted,
                    0.72f
                );
            }
            else if (!string.IsNullOrEmpty(item.DisabledStatus))
            {
                var statusW = ImGui.CalcTextSize(item.DisabledStatus).X;
                drawList.AddText(new Vector2(rowMax.X - statusW - (10f * scale), textY), InstallerTheme.U32(InstallerTheme.TextMuted), item.DisabledStatus);
            }
        }

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(availW, totalH));
    }

    private static void DrawInformation(PluginDetail detail)
    {
        var row = detail.Summary;

        var channel = string.IsNullOrEmpty(detail.ChannelLabel) ?
                          null :
                          $"（{detail.ChannelLabel}）";
        InstallerWidgets.KeyValue("版本", $"{row.VersionText}{channel}");

        if (row.IsDev)
        {
            if (!string.IsNullOrEmpty(detail.DLLPath) && InstallerWidgets.KeyValue("路径", detail.DLLPath, "点击复制"))
                InstallerClipboard.Copy(detail.DLLPath, "插件路径");
        }
        else
        {
            if (InstallerWidgets.KeyValue("来源仓库", detail.RepoDisplayName, $"{row.RepoURL}\n点击复制链接"))
                InstallerClipboard.Copy(row.RepoURL, "仓库链接");
        }

        if (!string.IsNullOrEmpty(row.InternalName) && InstallerWidgets.KeyValue("内部名", row.InternalName, "点击复制"))
            InstallerClipboard.Copy(row.InternalName, "内部名");

        var memberFolders = detail.Folders.Where(f => f.IsInFolder).Select(f => f.FolderName).ToArray();
        if (memberFolders.Length > 0)
            InstallerWidgets.KeyValue("所属文件夹", string.Join("、", memberFolders));

        if (detail.Tags is { Count: > 0 })
            InstallerWidgets.KeyValue("分类", string.Join("、", detail.Tags));

        if (!string.IsNullOrEmpty(detail.WorkingPluginIDText) && InstallerWidgets.KeyValue("标识符", detail.WorkingPluginIDText, "点击复制"))
            InstallerClipboard.Copy(detail.WorkingPluginIDText, "插件标识符");

        if (!string.IsNullOrEmpty(detail.SanitizedNamespace) && InstallerWidgets.KeyValue("命名空间", detail.SanitizedNamespace, "点击复制"))
            InstallerClipboard.Copy(detail.SanitizedNamespace, "命名空间");
    }

    private void DrawHeader(PluginDetail detail, bool isBusy, Action? onCloseRequested)
    {
        var row      = detail.Summary;
        var scale    = InstallerTheme.Scale;
        var start    = ImGui.GetCursorScreenPos();
        var width    = ImGui.GetContentRegionAvail().X;
        var drawList = ImGui.GetWindowDrawList();
        var iconSize = 52f * scale;

        var source = new PluginImageSource
        (
            row.IconKey ?? row.PluginKey,
            row.InternalName,
            row.IconURL,
            null,
            row.Dip17Channel,
            row.DevPluginDirectory
        );
        var texture = imageCache.TryGetIcon(in source, out var cached, out _) && cached != null ?
                          cached :
                          imageCache.DefaultIcon;
        drawList.AddImageRounded
        (
            texture.Handle,
            start,
            start + new Vector2(iconSize),
            Vector2.Zero,
            Vector2.One,
            InstallerTheme.U32(Vector4.One),
            MathF.Min(InstallerTheme.Rounding * 1.5f, iconSize * 0.25f)
        );

        // 右上角：更多、关闭
        var buttonSize = InstallerWidgets.IconButtonSize;
        var buttonGap  = 2f * scale;
        var x          = start.X + width;

        if (onCloseRequested != null)
        {
            x -= buttonSize;
            ImGui.SetCursorScreenPos
            (
                start with
                {
                    X = x
                }
            );
            if (InstallerWidgets.IconButton("##detail_close", FontAwesomeIcon.Times, "关闭详情"))
                onCloseRequested();
            x -= buttonGap;
        }

        x -= buttonSize;
        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = x
            }
        );
        if (InstallerWidgets.IconButton("##detail_more", FontAwesomeIcon.EllipsisH, "更多操作"))
            ImGui.OpenPopup(MENU_POPUP_ID);
        ImGui.SetNextWindowPos(new Vector2(x + buttonSize, start.Y + buttonSize + (2f * scale)), ImGuiCond.Appearing, new Vector2(1f, 0f));

        using (InstallerWidgets.PushMenuStyle())
        using (var menu = ImRaii.Popup(MENU_POPUP_ID))
        {
            if (menu)
                actions.DrawMenuItems(row, isBusy, detail);
        }

        var textX = start.X + iconSize + (12f * scale);
        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = textX
            }
        );
        InstallerWidgets.PageTitle(row.DisplayName, null, MathF.Max(1f, x - textX - (6f * scale)));

        var author = string.IsNullOrWhiteSpace(row.Author) ?
                         "未知作者" :
                         row.Author;
        if (!string.IsNullOrWhiteSpace(row.DevNickname))
            author = $"{author}（{row.DevNickname}）";

        var textY      = start.Y + InstallerTheme.ControlHeight + (4f * scale);
        var metaAvailW = MathF.Max(1f, start.X + width - textX);
        var downloadText = !row.IsDev && row.DownloadCount > 0 ?
                               $"{row.DownloadCount:N0}次下载" :
                               null;
        var downloadW = downloadText != null ?
                            ImGui.CalcTextSize(downloadText).X :
                            0f;
        var showDownload = downloadText != null && metaAvailW > downloadW + (60f * scale);
        var authorMaxW = showDownload ?
                             metaAvailW - downloadW - (10f * scale) :
                             metaAvailW;
        var authorText = InstallerText.Fit(author, authorMaxW);
        drawList.AddText(new Vector2(textX, textY), InstallerTheme.U32(InstallerTheme.TextSecondary), authorText.Text ?? string.Empty);

        if (authorText.IsTruncated)
        {
            var lineH = ImGui.GetTextLineHeight();
            if (ImGui.IsWindowHovered() && ImGui.IsMouseHoveringRect(new Vector2(textX, textY), new Vector2(textX + authorText.Width, textY + lineH)))
                ImGui.SetTooltip(author);
        }

        if (showDownload)
        {
            drawList.AddText
            (
                new Vector2(textX + authorText.Width + (10f * scale), textY),
                InstallerTheme.U32(InstallerTheme.TextMuted),
                downloadText!
            );
        }

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, iconSize));
    }

    private void DrawPrimaryActions(PluginDetail detail, bool isBusy)
    {
        var row   = detail.Summary;
        var scale = InstallerTheme.Scale;
        var gap   = 6f * scale;

        if (!row.IsInstalled)
        {
            if (!string.IsNullOrEmpty(detail.InstalledFromOtherRepoName))
            {
                InstallerWidgets.Notice("##other_repo", NoticeTone.Info, $"此插件从 {detail.InstalledFromOtherRepoName} 安装，卸载后才能改用当前来源。");
                return;
            }

            actions.DrawInstallButton(row, isBusy, $"安装 {row.VersionText}", ButtonKind.Primary);

            if (configuration.DoPluginTest && row is { HasTestingAvailable: true, IsTesting: false })
            {
                ImGui.SameLine(0f, gap);
                if (InstallerWidgets.Button("##install_testing", "安装测试版", enabled: row.CanInstallTesting && !isBusy))
                    actions.InstallTesting(row);
            }

            return;
        }

        var start            = ImGui.GetCursorScreenPos();
        var width            = ImGui.GetContentRegionAvail().X;
        var hasUpdate        = row.AvailableUpdateVersion != null && !row.IsDev;
        var showUpdateEnable = hasUpdate                          && !row.IsToggleChecked;
        var showOpen         = row is { IsLoaded: true, HasMainUI: true };
        var showSettings     = row is { IsLoaded: true, HasConfigUI: true };
        var status           = GetStatusText(row);
        var statusWidth = status != null ?
                              ImGui.CalcTextSize(status).X + (8f * scale) :
                              0f;
        var updateLabel = $"更新至 {row.AvailableUpdateVersion}";

        // 从完整布局开始，空间不足时依次省略按钮图标、版本号、状态文字与次要更新按钮
        var              available    = width - InstallerWidgets.ToggleWidth - gap;
        FontAwesomeIcon? openIcon     = FontAwesomeIcon.ArrowUpRightFromSquare;
        FontAwesomeIcon? settingsIcon = FontAwesomeIcon.Cog;

        if (Measure() + statusWidth > available)
            openIcon = settingsIcon = null;
        if (hasUpdate && Measure() + statusWidth > available)
            updateLabel = "更新";
        if (showUpdateEnable && Measure() + statusWidth > available)
            showUpdateEnable = false;
        var showStatus = status != null && Measure() + statusWidth <= available;

        if (hasUpdate)
        {
            actions.DrawUpdateButton(row, isBusy, updateLabel);
            ImGui.SameLine(0f, gap);

            if (showUpdateEnable)
            {
                if (InstallerWidgets.Button("##update_enable", "更新并启用", enabled: row.CanUpdate && !isBusy))
                    actions.UpdateAndEnable(row);
                ImGui.SameLine(0f, gap);
            }
        }

        if (showOpen)
        {
            if (InstallerWidgets.Button("##open", "打开", icon: openIcon))
                host.OpenMainUI(row.PluginKey);
            ImGui.SameLine(0f, gap);
        }

        if (showSettings && InstallerWidgets.Button("##settings", "设置", icon: settingsIcon))
            host.OpenConfigUI(row.PluginKey);

        var toggleX = start.X + width - InstallerWidgets.ToggleWidth;

        if (showStatus)
        {
            ImGui.GetWindowDrawList().AddText
            (
                new Vector2(toggleX - statusWidth, start.Y + ((InstallerTheme.ControlHeight - ImGui.GetTextLineHeight()) * 0.5f)),
                InstallerTheme.U32(InstallerTheme.TextSecondary),
                status!
            );
        }

        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = toggleX
            }
        );
        actions.DrawToggle(row, isBusy);

        return;

        float Measure() =>
            (hasUpdate ?
                 InstallerWidgets.GetButtonWidth(updateLabel) + gap :
                 0f) +
            (showUpdateEnable ?
                 InstallerWidgets.GetButtonWidth("更新并启用") + gap :
                 0f) +
            (showOpen ?
                 InstallerWidgets.GetButtonWidth("打开", openIcon) + gap :
                 0f) +
            (showSettings ?
                 InstallerWidgets.GetButtonWidth("设置", settingsIcon) + gap :
                 0f);
    }

    private void DrawOperation(PluginOperationSnapshot? operation)
    {
        if (operation == null)
            return;

        if (operation.Stage == PluginOperationStage.Failed)
        {
            var kind = PluginInstallerFormatting.FormatOperationKindLabel(operation.Kind);
            var message = string.IsNullOrWhiteSpace(operation.ErrorMessage) ?
                              "请查看日志了解详情。" :
                              operation.ErrorMessage;
            var clicked = InstallerWidgets.Notice
            (
                "##operation_failed",
                NoticeTone.Error,
                $"{(kind.Length > 0 ? kind : "操作")}失败：{message}",
                new NoticeAction
                (
                    operation.CanRetry ?
                        "重试" :
                        null
                ),
                new NoticeAction("查看日志")
            );

            switch (clicked)
            {
                case 0:
                    operations.RetryOperation(operation.OperationId);
                    break;
                case 1:
                    Service<DalamudInterface>.Get().OpenLogWindow();
                    break;
            }

            ImGuiHelpers.ScaledDummy(8f);
            return;
        }

        if (!OperationBarView.IsActiveStage(operation.Stage))
            return;

        var progressText = PluginInstallerFormatting.FormatOperationProgressText(operation.Stage, operation.Download);
        if (InstallerWidgets.Notice
            (
                "##operation_active",
                NoticeTone.Info,
                progressText,
                new NoticeAction
                (
                    operation.CanCancel ?
                        "取消" :
                        null
                )
            ) ==
            0)
            operations.CancelOperation(operation.OperationId);

        if (OperationBarView.GetDownloadFraction(operation) is { } fraction)
        {
            var max    = ImGui.GetItemRectMax();
            var min    = ImGui.GetItemRectMin();
            var height = 2f * InstallerTheme.Scale;
            InstallerWidgets.DrawProgressLine
            (
                ImGui.GetWindowDrawList(),
                min with
                {
                    Y = max.Y - height
                },
                new Vector2(max.X - min.X, height),
                fraction,
                false
            );
        }

        ImGuiHelpers.ScaledDummy(8f);
    }

    private void DrawWarning(PluginDetail detail, bool isBusy)
    {
        var row = detail.Summary;
        if (string.IsNullOrEmpty(row.WarningText))
            return;

        var failedToLoad = row.RuntimeState is PluginState.LoadError or PluginState.UnloadError or PluginState.DependencyResolutionFailed;
        var text = failedToLoad && row is { IsWantedByProfile: false, IsDev: false } ?
                       $"{row.WarningText}\n不再自动加载，重新启用即可恢复。" :
                       row.WarningText;

        var clicked = InstallerWidgets.Notice
        (
            "##warning",
            NoticeTone.Error,
            text,
            new NoticeAction
            (
                row.CanStopAutoLoad ?
                    "不再自动加载" :
                    null,
                !isBusy
            ),
            new NoticeAction
            (
                failedToLoad ?
                    "查看日志" :
                    null
            )
        );

        switch (clicked)
        {
            case 0:
                actions.StopAutoLoad(row);
                break;
            case 1:
                Service<DalamudInterface>.Get().OpenLogWindow();
                break;
        }

        ImGuiHelpers.ScaledDummy(8f);
    }

    private static void DrawAbout(PluginDetail detail)
    {
        var row = detail.Summary;

        if (!string.IsNullOrWhiteSpace(detail.AvailableUpdateChangelog))
        {
            InstallerWidgets.TextPanel
            (
                $"{row.AvailableUpdateVersion} 更新内容",
                detail.AvailableUpdateChangelog.Trim(),
                InstallerTheme.AccentText with
                {
                    W = 0.09f
                }
            );
            ImGuiHelpers.ScaledDummy(8f);
        }

        if (!string.IsNullOrWhiteSpace(detail.Description))
        {
            using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.TextSecondary))
                ImGui.TextWrapped(detail.Description.Trim());
            ImGuiHelpers.ScaledDummy(10f);
        }

        if (!string.IsNullOrWhiteSpace(detail.InstalledChangelog))
        {
            using (ImRaii.PushColor(ImGuiCol.HeaderHovered, InstallerTheme.Hover).Push(ImGuiCol.HeaderActive, InstallerTheme.Pressed))
            using (var tree = ImRaii.TreeNode($"当前版本（{row.VersionText}）更新内容###installed_changelog", ImGuiTreeNodeFlags.NoTreePushOnOpen))
            {
                if (tree)
                {
                    using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.TextSecondary))
                        ImGui.TextWrapped(detail.InstalledChangelog.Trim());
                }
            }

            ImGuiHelpers.ScaledDummy(8f);
        }
    }

    private void DrawDevSection(PluginDetail detail)
    {
        var key = detail.Summary.PluginKey;
        InstallerWidgets.SectionTitle("本地插件选项");

        if (InstallerWidgets.ToggleRow("##start_on_boot", "启动时自动加载", detail.DevStartOnBoot))
            preferences.SetDevPluginOptions(key, !detail.DevStartOnBoot);
        if (InstallerWidgets.ToggleRow("##auto_reload", "文件变动时自动重载", detail.DevAutoReload))
            preferences.SetDevPluginOptions(key, autoReload: !detail.DevAutoReload);
        if (InstallerWidgets.ToggleRow("##notify_errors", "报错时自动通知", detail.DevNotifyErrors))
            preferences.SetDevPluginOptions(key, notifyErrors: !detail.DevNotifyErrors);

        ImGuiHelpers.ScaledDummy(10f);
    }

    private bool DrawScreenshots(PluginDetail detail)
    {
        var row = detail.Summary;
        var imageSource = new PluginImageSource
        (
            row.InternalName,
            row.InternalName,
            row.IconURL,
            detail.ImageURLs,
            row.Dip17Channel,
            row.DevPluginDirectory
        );
        var hasImages = imageCache.TryGetImages(in imageSource, out var imageTextures);
        if (!hasImages || Array.TrueForAll(imageTextures, x => x == null))
            return false;

        const float THUMB_FACTOR    = 2.7f;
        const int   SCROLL_BAR_SIZE = 15;
        var         scale           = ImGuiHelpers.GlobalScale;

        using var sbSize  = ImRaii.PushStyle(ImGuiStyleVar.ScrollbarSize, SCROLL_BAR_SIZE);
        using var sbBg    = ImRaii.PushColor(ImGuiCol.ScrollbarBg, Vector4.Zero);
        using var imageBg = ImRaii.PushColor(ImGuiCol.Button,      Vector4.Zero);

        var stripHeight = (PluginImageCache.PluginImageHeight / THUMB_FACTOR * scale) + SCROLL_BAR_SIZE;
        using var strip = ImRaii.Child
        (
            "##detail_image_strip"u8,
            new Vector2(-1, stripHeight),
            false,
            ImGuiWindowFlags.HorizontalScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground
        );

        if (!strip)
            return false;

        for (var i = 0; i < imageTextures.Length; i++)
        {
            var image = imageTextures[i];
            if (image == null)
                continue;

            var popupID = $"##detail_img_popup_{i}";

            float       xAct  = image.Width;
            float       yAct  = image.Height;
            const float X_MAX = PluginImageCache.PluginImageWidth;
            const float Y_MAX = PluginImageCache.PluginImageHeight;

            if (xAct < X_MAX && yAct < Y_MAX)
            {
                var upScale = MathF.Min(X_MAX / xAct, Y_MAX / yAct);
                xAct *= upScale;
                yAct *= upScale;
            }

            var thumbSize     = ImGuiHelpers.ScaledVector2(xAct / THUMB_FACTOR, yAct / THUMB_FACTOR);
            var openThisPopup = false;

            using (ImRaii.PushId(i))
            using (ImRaii.PushStyle(ImGuiStyleVar.FramePadding, Vector2.Zero))
            {
                if (ImGui.ImageButton(image.Handle, thumbSize))
                    openThisPopup = true;
            }

            if (openThisPopup)
            {
                activeScreenshotPopupID = popupID;
                ImGui.OpenPopup(popupID);
            }

            if (activeScreenshotPopupID == popupID)
            {
                using var p1 = ImRaii.PushStyle(ImGuiStyleVar.PopupBorderSize, 0f);
                using var p2 = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding,   Vector2.Zero);
                using var p3 = ImRaii.PushStyle(ImGuiStyleVar.FramePadding,    Vector2.Zero);

                if (ImGui.BeginPopup(popupID))
                {
                    var vp   = ImGui.GetMainViewport().WorkSize * 0.85f;
                    var imgW = (float)image.Width;
                    var imgH = (float)image.Height;

                    if (imgW > vp.X || imgH > vp.Y)
                    {
                        var fit = MathF.Min(vp.X / imgW, vp.Y / imgH);
                        imgW *= fit;
                        imgH *= fit;
                    }

                    if (ImGui.ImageButton(image.Handle, new Vector2(imgW, imgH)))
                    {
                        activeScreenshotPopupID = null;
                        ImGui.CloseCurrentPopup();
                    }

                    ImGui.EndPopup();
                }
                else
                    activeScreenshotPopupID = null;
            }

            if (i < imageTextures.Length - 1)
            {
                ImGui.SameLine();
                ImGuiHelpers.ScaledDummy(5, 0);
                ImGui.SameLine();
            }
        }

        return true;
    }

    private readonly record struct DirectoryActionItem
    (
        string          ID,
        string          Label,
        FontAwesomeIcon Icon,
        bool            Enabled,
        string?         DisabledStatus,
        Action          OnClick
    );

    private enum DetailTab
    {
        Overview,
        Commands,
        Settings,
        Information
    }

    #region 常量

    private const string MENU_POPUP_ID = "##detail_menu";

    private static readonly string[] AutoUpdateLabels =
    [
        "跟随全局",
        "总是更新",
        "从不更新"
    ];

    #endregion
}
