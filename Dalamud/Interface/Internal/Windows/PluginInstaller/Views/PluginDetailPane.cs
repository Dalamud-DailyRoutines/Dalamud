using System.Collections.Generic;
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
/// 插件详情面板：头部与主要操作固定在顶部，其余内容随面板滚动。
/// </summary>
internal sealed class PluginDetailPane
{
    private readonly CatalogQueryService     catalog;
    private readonly PluginOperationService  operations;
    private readonly PluginPreferenceService preferences;
    private readonly PluginHostService       host;
    private readonly PluginImageCache        imageCache;
    private readonly DalamudConfiguration    configuration;
    private readonly PluginActions           actions;

    private string? lastPluginKey;
    private bool    resetScrollPending;
    private string? activeScreenshotPopupID;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginDetailPane"/> class.
    /// </summary>
    /// <param name="catalog">插件目录查询服务。</param>
    /// <param name="operations">插件操作服务。</param>
    /// <param name="preferences">插件偏好服务。</param>
    /// <param name="host">宿主交互服务。</param>
    /// <param name="imageCache">插件图标与截图缓存。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="actions">插件操作。</param>
    public PluginDetailPane
    (
        CatalogQueryService     catalog,
        PluginOperationService  operations,
        PluginPreferenceService preferences,
        PluginHostService       host,
        PluginImageCache        imageCache,
        DalamudConfiguration    configuration,
        PluginActions           actions
    )
    {
        this.catalog       = catalog     ?? throw new ArgumentNullException(nameof(catalog));
        this.operations    = operations  ?? throw new ArgumentNullException(nameof(operations));
        this.preferences   = preferences ?? throw new ArgumentNullException(nameof(preferences));
        this.host          = host        ?? throw new ArgumentNullException(nameof(host));
        this.imageCache    = imageCache;
        this.configuration = configuration;
        this.actions       = actions;
    }

    /// <summary>
    /// 绘制插件详情面板。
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
            this.lastPluginKey = null;
            return;
        }

        if (isNarrowMode)
        {
            if (InstallerWidgets.Button("##detail_back", "返回列表", ButtonKind.Ghost, FontAwesomeIcon.ArrowLeft))
                onCloseRequested();
            ImGuiHelpers.ScaledDummy(2f);
        }

        var detail = this.catalog.GetPluginDetail(selectedPluginKey);

        if (detail == null)
        {
            if (InstallerWidgets.EmptyState(FontAwesomeIcon.QuestionCircle, "找不到此插件", "插件可能被删除了，或所属仓库尚未加载。", "关闭详情"))
                onCloseRequested();
            return;
        }

        if (!string.Equals(this.lastPluginKey, selectedPluginKey, StringComparison.Ordinal))
        {
            this.lastPluginKey           = selectedPluginKey;
            this.resetScrollPending      = true;
            this.activeScreenshotPopupID = null;

            if (detail.Summary.IsNew)
                this.preferences.SetSeen(selectedPluginKey);
        }

        using var detailId = ImRaii.PushId(selectedPluginKey);
        var       row      = detail.Summary;
        operationsByPluginKey.TryGetValue(row.PluginKey, out var operation);
        var isBusy = busyLockKeys.Contains(row.LockKey);

        this.DrawHeader
        (
            detail,
            isBusy,
            isNarrowMode ?
                null :
                onCloseRequested
        );
        ImGuiHelpers.ScaledDummy(8f);
        this.DrawPrimaryActions(detail, isBusy);
        ImGuiHelpers.ScaledDummy(6f);

        using var scrollChild = ImRaii.Child("##XlInstallerDetailScroll"u8, new Vector2(-1, -1), false);
        if (!scrollChild)
            return;

        // 仅在切换插件时回到顶部，后台刷新时保持阅读位置
        if (this.resetScrollPending)
        {
            ImGui.SetScrollY(0f);
            this.resetScrollPending = false;
        }

        this.DrawOperation(operation);
        this.DrawWarning(detail, isBusy);
        DrawAbout(detail);

        if (row.IsDev)
            this.DrawDevSection(detail);

        if ((detail.ImageURLs.Count > 0 || !string.IsNullOrWhiteSpace(row.Dip17Channel) || this.configuration.DevMode == true) &&
            this.DrawScreenshots(detail))
        {
            ImGuiHelpers.ScaledDummy(8f);
        }

        DrawCommands(detail);
        DrawInformation(detail);
        ImGuiHelpers.ScaledDummy(8f);
    }

    private static string GetStatusText(PluginRow row) => row.RuntimeState switch
    {
        PluginState.Loading                                             => "正在加载",
        PluginState.Unloading                                           => "正在卸载",
        PluginState.LoadError or PluginState.DependencyResolutionFailed => "加载失败",
        PluginState.UnloadError                                         => "卸载失败",
        _ => row.IsLoaded ?
                 "已启用" :
                 "已禁用"
    };

    private static void DrawCommands(PluginDetail detail)
    {
        if (detail.Commands.Count == 0)
            return;

        InstallerWidgets.SectionTitle("指令");
        var commandWidth = 0f;
        foreach (var command in detail.Commands)
            commandWidth = MathF.Max(commandWidth, ImGui.CalcTextSize(command.Command).X);
        commandWidth = MathF.Min(commandWidth, ImGui.GetContentRegionAvail().X * 0.45f) + (14f * InstallerTheme.Scale);

        for (var i = 0; i < detail.Commands.Count; i++)
        {
            var command = detail.Commands[i];
            if (string.IsNullOrEmpty(command.Command))
                continue;

            using var id     = ImRaii.PushId(i);
            var       startX = ImGui.GetCursorPosX();
            ImGui.TextColored(InstallerTheme.AccentText, command.Command);

            if (ImGui.IsItemHovered())
            {
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                ImGui.SetTooltip("点击复制");
            }

            if (ImGui.IsItemClicked())
                InstallerClipboard.Copy(command.Command, $"指令 {command.Command}");

            if (string.IsNullOrWhiteSpace(command.HelpMessage))
                continue;

            ImGui.SameLine(startX + commandWidth);
            using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.TextSecondary))
                ImGui.TextWrapped(command.HelpMessage);
        }

        ImGuiHelpers.ScaledDummy(10f);
    }

    private static void DrawInformation(PluginDetail detail)
    {
        var row = detail.Summary;
        InstallerWidgets.SectionTitle("信息");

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

        if (detail.MemberPresetNames.Count > 0)
            InstallerWidgets.KeyValue("所属合集", string.Join("、", detail.MemberPresetNames));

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
        var texture = this.imageCache.TryGetIcon(in source, out var cached, out _) && cached != null ?
                          cached :
                          this.imageCache.DefaultIcon;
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

        // 右上角：收藏、更多、关闭
        var buttonSize = InstallerWidgets.IconButtonSize;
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
                this.actions.DrawMenuItems(row, isBusy, detail);
        }

        if (row.IsInstalled)
        {
            x -= buttonSize;
            ImGui.SetCursorScreenPos
            (
                start with
                {
                    X = x
                }
            );

            if (InstallerWidgets.IconButton
                (
                    "##detail_favorite",
                    FontAwesomeIcon.Star,
                    row.IsFavorite ?
                        "取消收藏" :
                        "收藏",
                    row.IsFavorite ?
                        InstallerTheme.Warning :
                        InstallerTheme.TextMuted
                ))
            {
                this.preferences.SetFavorite(row.PluginKey, !row.IsFavorite);
            }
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
        var authorText = InstallerText.Fit(author, (start.X + width - textX) * 0.6f);
        drawList.AddText(new Vector2(textX, textY), InstallerTheme.U32(InstallerTheme.TextSecondary), authorText.Text ?? string.Empty);

        if (!row.IsDev && row.DownloadCount > 0)
        {
            drawList.AddText
            (
                new Vector2(textX + authorText.Width + (10f * scale), textY),
                InstallerTheme.U32(InstallerTheme.TextMuted),
                $"{row.DownloadCount:N0}次下载"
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

            this.actions.DrawInstallButton(row, isBusy, $"安装 {row.VersionText}", ButtonKind.Primary);

            if (this.configuration.DoPluginTest && row is { HasTestingAvailable: true, IsTesting: false })
            {
                ImGui.SameLine(0f, gap);
                if (InstallerWidgets.Button("##install_testing", "安装测试版", enabled: row.CanInstallTesting && !isBusy))
                    this.actions.InstallTesting(row);
            }

            return;
        }

        var start        = ImGui.GetCursorScreenPos();
        var width        = ImGui.GetContentRegionAvail().X;
        var hasUpdate    = row.AvailableUpdateVersion != null && !row.IsDev;
        var showOpen     = row is { IsLoaded: true, HasMainUI: true };
        var showSettings = row is { IsLoaded: true, HasConfigUI: true };
        var status       = GetStatusText(row);
        var statusWidth  = ImGui.CalcTextSize(status).X + (8f * scale);
        var updateLabel  = $"更新至 {row.AvailableUpdateVersion}";

        // 从完整布局开始，空间不足时依次省略按钮图标、版本号、状态文字
        var              available    = width - InstallerWidgets.ToggleWidth - gap;
        FontAwesomeIcon? openIcon     = FontAwesomeIcon.ArrowUpRightFromSquare;
        FontAwesomeIcon? settingsIcon = FontAwesomeIcon.Cog;

        if (Measure() + statusWidth > available)
            openIcon = settingsIcon = null;
        if (hasUpdate && Measure() + statusWidth > available)
            updateLabel = "更新";
        var showStatus = Measure() + statusWidth <= available;

        if (hasUpdate)
        {
            this.actions.DrawUpdateButton(row, isBusy, updateLabel);
            ImGui.SameLine(0f, gap);

            if (!row.IsToggleChecked)
            {
                if (InstallerWidgets.Button("##update_enable", "更新并启用", enabled: row.CanUpdate && !isBusy))
                    this.actions.UpdateAndEnable(row);
                ImGui.SameLine(0f, gap);
            }
        }

        if (showOpen)
        {
            if (InstallerWidgets.Button("##open", "打开", icon: openIcon))
                this.host.OpenMainUI(row.PluginKey);
            ImGui.SameLine(0f, gap);
        }

        if (showSettings && InstallerWidgets.Button("##settings", "设置", icon: settingsIcon))
            this.host.OpenConfigUI(row.PluginKey);

        var toggleX = start.X + width - InstallerWidgets.ToggleWidth;

        if (showStatus)
        {
            ImGui.GetWindowDrawList().AddText
            (
                new Vector2(toggleX - statusWidth, start.Y + ((InstallerTheme.ControlHeight - ImGui.GetTextLineHeight()) * 0.5f)),
                InstallerTheme.U32(InstallerTheme.TextSecondary),
                status
            );
        }

        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = toggleX
            }
        );
        this.actions.DrawToggle(row, isBusy);

        return;

        float Measure() =>
            (hasUpdate ?
                 InstallerWidgets.GetButtonWidth(updateLabel) + gap :
                 0f) +
            (hasUpdate && !row.IsToggleChecked ?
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
                    this.operations.RetryOperation(operation.OperationId);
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
            this.operations.CancelOperation(operation.OperationId);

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
                this.actions.StopAutoLoad(row);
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
            this.preferences.SetDevPluginOptions(key, startOnBoot: !detail.DevStartOnBoot);
        if (InstallerWidgets.ToggleRow("##auto_reload", "文件变动时自动重载", detail.DevAutoReload))
            this.preferences.SetDevPluginOptions(key, autoReload: !detail.DevAutoReload);
        if (InstallerWidgets.ToggleRow("##notify_errors", "出错时显示通知", detail.DevNotifyErrors))
            this.preferences.SetDevPluginOptions(key, notifyErrors: !detail.DevNotifyErrors);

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
        var hasImages = this.imageCache.TryGetImages(in imageSource, out var imageTextures);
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
                this.activeScreenshotPopupID = popupID;
                ImGui.OpenPopup(popupID);
            }

            if (this.activeScreenshotPopupID == popupID)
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
                        this.activeScreenshotPopupID = null;
                        ImGui.CloseCurrentPopup();
                    }

                    ImGui.EndPopup();
                }
                else
                {
                    this.activeScreenshotPopupID = null;
                }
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

    #region 常量

    private const string MENU_POPUP_ID = "##detail_menu";

    #endregion
}
