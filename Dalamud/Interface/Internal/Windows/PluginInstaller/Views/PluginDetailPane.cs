using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Numerics;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Components;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件安装器右侧独立详情面板视图（含按需截图画廊与滚动位置保持）。
/// </summary>
internal sealed class PluginDetailPane
{
    private static readonly ModuleLog Log = ModuleLog.Create<PluginDetailPane>();

    private static readonly Vector4 ChangelogBgColor = new(0.114f, 0.584f, 0.192f, 0.678f);
    private static readonly Vector4 ChangelogTextColor = new(0.812f, 1.000f, 0.816f, 1.000f);

    private readonly PluginInstallerBackend backend;
    private readonly PluginImageCache imageCache;
    private readonly DalamudConfiguration configuration;
    private readonly InstallerModalsView modalsView;

    private string? lastPluginKey;
    private bool resetScrollPending;
    private string? activeScreenshotPopupId;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginDetailPane"/> class.
    /// </summary>
    /// <param name="backend">安装器后端协调器。</param>
    /// <param name="imageCache">插件图标与截图缓存。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="modalsView">弹窗视图。</param>
    public PluginDetailPane(
        PluginInstallerBackend backend,
        PluginImageCache imageCache,
        DalamudConfiguration configuration,
        InstallerModalsView modalsView)
    {
        this.backend = backend;
        this.imageCache = imageCache;
        this.configuration = configuration;
        this.modalsView = modalsView;
    }

    /// <summary>
    /// 绘制访问插件主页按钮。
    /// </summary>
    /// <param name="repoUrl">插件主页 URL。</param>
    /// <param name="big">是否显示带文字的大按钮。</param>
    /// <returns>若按钮被绘制则为 <see langword="true"/>。</returns>
    public static bool DrawVisitRepoUrlButton(string? repoUrl, bool big)
    {
        if (string.IsNullOrEmpty(repoUrl) || !repoUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return false;

        var clicked = big
            ? ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Globe, "插件主页")
            : ImGuiComponents.IconButton(FontAwesomeIcon.Globe);

        if (clicked)
        {
            try
            {
                _ = Process.Start(new ProcessStartInfo
                {
                    FileName = repoUrl,
                    UseShellExecute = true,
                });
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Could not open repository URL {RepoUrl}", repoUrl);
            }
        }

        if (!big && ImGui.IsItemHovered())
            ImGui.SetTooltip("插件主页");

        return true;
    }

    /// <summary>
    /// 绘制插件详情面板。
    /// </summary>
    /// <param name="selectedPluginKey">当前选中的插件键；为空时不绘制。</param>
    /// <param name="isNarrowMode">是否处于窄窗口单页详情模式。</param>
    /// <param name="onCloseRequested">点击“返回列表”或关闭详情按钮时的回调。</param>
    /// <param name="operationsByPluginKey">按 PluginKey 索引的当前操作快照字典。</param>
    /// <param name="busyLockKeys">当前处于活跃操作状态的 LockKey 集合。</param>
    public void Draw(
        string? selectedPluginKey,
        bool isNarrowMode,
        Action? onCloseRequested,
        IReadOnlyDictionary<string, PluginOperationSnapshot> operationsByPluginKey,
        IReadOnlySet<string> busyLockKeys)
    {
        if (string.IsNullOrEmpty(selectedPluginKey))
        {
            this.lastPluginKey = null;
            return;
        }

        if (isNarrowMode)
        {
            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.ArrowLeft, "返回列表"))
                onCloseRequested?.Invoke();

            ImGui.Separator();
        }
        else if (onCloseRequested != null)
        {
            var closeSizePx = ImGui.GetFrameHeight();
            var closeBtnSize = new Vector2(closeSizePx) / ImGuiHelpers.GlobalScale;
            var availX = ImGui.GetContentRegionAvail().X;

            ImGui.SetCursorPosX(ImGui.GetCursorPosX() + MathF.Max(0f, availX - closeSizePx));
            if (ImGuiComponents.IconButton("##detail_close", FontAwesomeIcon.Times, Vector4.Zero, null, null, closeBtnSize))
                onCloseRequested();

            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("关闭详情");
        }

        var detail = this.backend.GetPluginDetail(selectedPluginKey);
        if (detail == null)
        {
            DrawCenteredHint("插件信息暂不可用");
            return;
        }

        if (!string.Equals(this.lastPluginKey, selectedPluginKey, StringComparison.Ordinal))
        {
            this.lastPluginKey = selectedPluginKey;
            this.resetScrollPending = true;
            this.activeScreenshotPopupId = null;

            if (detail.Summary.IsNew)
                this.backend.SetPluginSeen(selectedPluginKey);
        }

        using var scrollChild = ImRaii.Child("##XlInstallerDetailScroll"u8, new Vector2(-1, -1), false);
        if (!scrollChild)
            return;

        using var contentIndent = ImRaii.PushIndent(4f);

        // 仅在切换插件时重置滚动条，后台刷新时保持当前阅读位置
        if (this.resetScrollPending)
        {
            ImGui.SetScrollY(0f);
            this.resetScrollPending = false;
        }

        using var detailId = ImRaii.PushId(selectedPluginKey);

        operationsByPluginKey.TryGetValue(detail.Summary.PluginKey, out var operation);
        var isBusy = busyLockKeys.Contains(detail.Summary.LockKey);

        // 顶部活跃或失败操作状态条
        if (operation != null)
            this.DrawOperationBanner(operation);

        this.DrawHeader(detail);
        ImGuiHelpers.ScaledDummy(6);

        if (detail.Tags is { Count: > 0 } && DrawTagsSection(detail.Tags))
            ImGuiHelpers.ScaledDummy(6);

        if (!string.IsNullOrEmpty(detail.Summary.WarningText))
        {
            this.DrawWarningBanner(detail);
            ImGuiHelpers.ScaledDummy(6);
        }

        this.DrawActionBar(detail, isBusy);
        ImGuiHelpers.ScaledDummy(6);
        ImGui.Separator();
        ImGuiHelpers.ScaledDummy(6);

        if (!string.IsNullOrWhiteSpace(detail.Description))
        {
            ImGui.TextWrapped(detail.Description);
            ImGuiHelpers.ScaledDummy(8);
        }

        // 开发版插件选项与校验警告
        if (detail.Summary.IsDev)
        {
            this.DrawDevSection(detail);
            ImGuiHelpers.ScaledDummy(8);
        }

        // 按需加载截图画廊
        if (detail.ImageUrls.Count > 0 || !string.IsNullOrWhiteSpace(detail.Summary.Dip17Channel) || this.configuration.DevMode == true)
        {
            if (this.DrawScreenshots(detail))
                ImGuiHelpers.ScaledDummy(8);
        }

        // 已加载指令列表
        if (detail.Commands.Count > 0)
        {
            this.DrawCommandsSection(detail);
            ImGuiHelpers.ScaledDummy(8);
        }

        // 更新日志
        if (!string.IsNullOrWhiteSpace(detail.AvailableUpdateChangelog))
        {
            ImGui.Text($"可用更新日志（v{detail.Summary.AvailableUpdateVersion}）");
            DrawChangelogBox(detail.AvailableUpdateChangelog);
            ImGuiHelpers.ScaledDummy(6);
        }

        if (!string.IsNullOrWhiteSpace(detail.InstalledChangelog))
        {
            if (ImGui.TreeNode($"更新日志（v{detail.Summary.VersionText}）"))
            {
                DrawChangelogBox(detail.InstalledChangelog);
                ImGui.TreePop();
            }
        }

        if (!detail.Summary.IsDev && (!string.IsNullOrEmpty(detail.WorkingPluginIdText) || !string.IsNullOrEmpty(detail.SanitizedNamespace)))
        {
            ImGuiHelpers.ScaledDummy(6);
            if (ImGui.TreeNode("开发者标识符"))
            {
                if (!string.IsNullOrEmpty(detail.WorkingPluginIdText))
                    ImGui.TextColored(ImGuiColors.DalamudGrey, $"插件生效标识符：{detail.WorkingPluginIdText}");
                if (!string.IsNullOrEmpty(detail.SanitizedNamespace))
                    ImGui.TextColored(ImGuiColors.DalamudGrey, $"命名空间：{detail.SanitizedNamespace}");
                ImGui.TreePop();
            }
        }
    }

    private static void DrawCenteredHint(string text)
    {
        var avail = ImGui.GetContentRegionAvail();
        ImGui.SetCursorPosY(ImGui.GetCursorPosY() + MathF.Max(20f, (avail.Y - ImGui.GetTextLineHeight()) * 0.45f));
        using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudGrey))
            ImGuiHelpers.CenteredText(text);
    }

    private static void DrawChangelogBox(string changelog)
    {
        using var bg = ImRaii.PushColor(ImGuiCol.ChildBg, ChangelogBgColor);
        using var fg = ImRaii.PushColor(ImGuiCol.Text, ChangelogTextColor);
        using var pad = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, ImGuiHelpers.ScaledVector2(8, 6));

        var boxHeight = MathF.Min(160f * ImGuiHelpers.GlobalScale, MathF.Max(72f * ImGuiHelpers.GlobalScale, ImGui.CalcTextSize(changelog, false, MathF.Max(100f, ImGui.GetContentRegionAvail().X - 24f)).Y + (20f * ImGuiHelpers.GlobalScale)));
        using var child = ImRaii.Child("##changelog_box"u8, new Vector2(-1, boxHeight), true, ImGuiWindowFlags.NoNavFocus | ImGuiWindowFlags.NoNavInputs);
        if (child)
            ImGui.TextWrapped(changelog);
    }

    private static bool DrawTagsSection(IReadOnlyList<string> tags)
    {
        var scale = ImGuiHelpers.GlobalScale;
        var drawList = ImGui.GetWindowDrawList();
        var padX = 6f * scale;
        var padY = 2f * scale;
        var gapX = 5f * scale;
        var gapY = 4f * scale;
        var rounding = 4f * scale;
        var bgColor = ImGui.ColorConvertFloat4ToU32(ImGuiColors.DalamudGrey with { W = 0.20f });
        var textColor = ImGui.GetColorU32(ImGuiColors.DalamudGrey2);

        var startScreenPos = ImGui.GetCursorScreenPos();
        var availWidth = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var lineHeight = ImGui.GetTextLineHeight() + (padY * 2f);

        var curX = 0f;
        var curY = 0f;
        var maxUsedWidth = 0f;
        var drawnAny = false;

        for (var i = 0; i < tags.Count; i++)
        {
            var tag = tags[i];
            var textSize = ImGui.CalcTextSize(tag);
            var chipW = textSize.X + (padX * 2f);

            if (curX > 0f && curX + chipW > availWidth)
            {
                curX = 0f;
                curY += lineHeight + gapY;
            }

            var min = new Vector2(startScreenPos.X + curX, startScreenPos.Y + curY);
            var max = new Vector2(min.X + chipW, min.Y + lineHeight);
            drawList.AddRectFilled(min, max, bgColor, rounding);
            drawList.AddText(new Vector2(min.X + padX, min.Y + padY), textColor, tag);

            maxUsedWidth = MathF.Max(maxUsedWidth, curX + chipW);
            curX += chipW + gapX;
            drawnAny = true;
        }

        if (drawnAny)
            ImGui.Dummy(new Vector2(MathF.Min(availWidth, maxUsedWidth), curY + lineHeight));

        return drawnAny;
    }

    private void DrawOperationBanner(PluginOperationSnapshot operation)
    {
        var isActive = OperationBarView.IsActiveStage(operation.Stage);
        if (!isActive && operation.Stage != PluginOperationStage.Failed)
            return;

        var scale = ImGuiHelpers.GlobalScale;
        var kindLabel = PluginInstallerFormatting.FormatOperationKindLabel(operation.Kind);

        if (isActive)
        {
            var hasBar = OperationBarView.HasDownloadProgressBar(operation);
            using var bg = ImRaii.PushColor(ImGuiCol.ChildBg, ImGuiColors.InfoBackground with { W = 0.25f });
            using var pad = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, ImGuiHelpers.ScaledVector2(8, 6));
            var h = hasBar
                ? ImGui.GetTextLineHeight() + (22f * scale) + (18f * scale)
                : MathF.Max(ImGui.GetTextLineHeight(), ImGui.GetFrameHeight()) + (14f * scale);
            using var box = ImRaii.Child("##detail_op_active"u8, new Vector2(-1, h), true, ImGuiWindowFlags.NoScrollbar);
            if (box)
            {
                var progressText = PluginInstallerFormatting.FormatOperationProgressText(operation.Stage, operation.Download);
                var headerPrefix = kindLabel.Length > 0 ? $"正在{kindLabel}" : "正在处理";
                var showDetailText = !string.IsNullOrEmpty(progressText) &&
                                     !string.Equals(progressText, headerPrefix, StringComparison.Ordinal);
                if (hasBar)
                {
                    ImGui.TextUnformatted($"{headerPrefix}……");
                    if (showDetailText)
                    {
                        ImGui.SameLine();
                        ImGui.TextColored(ImGuiColors.DalamudGrey2, progressText);
                    }

                    var cancelW = operation.CanCancel ? 60f * scale : 0f;
                    var barW = MathF.Max(80f * scale, ImGui.GetContentRegionAvail().X - cancelW - (cancelW > 0f ? ImGui.GetStyle().ItemSpacing.X : 0f));
                    OperationBarView.DrawOperationProgressBar(operation, new Vector2(barW, 20f * scale));

                    if (operation.CanCancel)
                    {
                        ImGui.SameLine();
                        if (ImGui.Button("取消", new Vector2(cancelW, 20f * scale)))
                            this.backend.CancelOperation(operation.OperationId);
                    }
                }
                else
                {
                    ImGui.AlignTextToFramePadding();
                    ImGui.TextUnformatted($"{headerPrefix}……");
                    if (showDetailText)
                    {
                        ImGui.SameLine();
                        ImGui.TextColored(ImGuiColors.DalamudGrey2, progressText);
                    }

                    if (operation.CanCancel)
                    {
                        var cancelW = 60f * scale;
                        var rightX = ImGui.GetWindowContentRegionMax().X - cancelW;
                        if (rightX > ImGui.GetCursorPosX())
                        {
                            ImGui.SameLine();
                            ImGui.SetCursorPosX(rightX);
                        }
                        else
                        {
                            ImGui.SameLine();
                        }

                        if (ImGui.Button("取消", new Vector2(cancelW, ImGui.GetFrameHeight())))
                            this.backend.CancelOperation(operation.OperationId);
                    }
                }
            }

            ImGuiHelpers.ScaledDummy(6);
            return;
        }

        // 失败横幅
        using (ImRaii.PushColor(ImGuiCol.ChildBg, ImGuiColors.ErrorBackground with { W = 0.25f }))
        using (ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, ImGuiHelpers.ScaledVector2(8, 6)))
        {
            var errMsg = operation.ErrorMessage ?? "操作失败";
            var textHeight = ImGui.CalcTextSize(errMsg, false, MathF.Max(120f, ImGui.GetContentRegionAvail().X - 24f)).Y;
            var h = textHeight + ImGui.GetFrameHeight() + (24f * scale);
            using var box = ImRaii.Child("##detail_op_failed"u8, new Vector2(-1, MathF.Min(180f * scale, h)), true, ImGuiWindowFlags.NoScrollbar);
            if (box)
            {
                using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.ErrorForeground))
                    ImGui.TextWrapped($"{(kindLabel.Length > 0 ? $"[{kindLabel}] " : string.Empty)}{errMsg}");

                if (operation.CanRetry)
                {
                    if (ImGui.SmallButton("重试"))
                        this.backend.RetryOperation(operation.OperationId);
                    ImGui.SameLine();
                }

                if (ImGui.SmallButton("查看日志"))
                    Service<DalamudInterface>.Get().OpenLogWindow();
            }
        }

        ImGuiHelpers.ScaledDummy(6);
    }

    private void DrawHeader(PluginDetailDto detail)
    {
        var row = detail.Summary;
        var iconSize = ImGuiHelpers.ScaledVector2(64, 64);
        var iconStart = ImGui.GetCursorPos();

        var iconTex = this.imageCache.DefaultIcon;
        var iconSource = new PluginImageSource(
            row.IconKey ?? row.PluginKey,
            row.InternalName,
            row.IconUrl,
            null,
            row.Dip17Channel,
            row.DevPluginDirectory);
        if (this.imageCache.TryGetIcon(in iconSource, out var cachedIcon, out _) && cachedIcon != null)
            iconTex = cachedIcon;

        ImGui.Image(iconTex.Handle, iconSize);

        IDalamudTextureWrap? overlay = null;
        if (row.AvailableUpdateVersion != null && !row.IsDev)
            overlay = this.imageCache.UpdateIcon;
        else if (row.HasWarning && ((row.IsInstalled && row.IsWantedByProfile) || row.IsOrphaned || row.IsIncompatible))
            overlay = this.imageCache.TroubleIcon;
        else if (!row.IsInstalled && row.IsOutdated)
            overlay = this.imageCache.OutdatedInstallableIcon;
        else if (row.IsInstalled && !row.IsWantedByProfile)
            overlay = this.imageCache.DisabledIcon;
        else if (row.IsInstalled && row.IsLoaded)
            overlay = this.imageCache.InstalledIcon;

        if (overlay != null)
        {
            ImGui.SetCursorPos(iconStart);
            ImGui.Image(overlay.Handle, iconSize);
        }

        ImGui.SameLine();
        ImGuiHelpers.ScaledDummy(6, 0);
        ImGui.SameLine();

        using (ImRaii.Group())
        {
            ImGui.TextUnformatted(row.DisplayName ?? string.Empty);

            ImGui.SameLine();
            ImGui.TextColored(ImGuiColors.DalamudGrey3, $"v{row.VersionText}");

            var channelLabel = !string.IsNullOrEmpty(detail.ChannelLabel)
                ? detail.ChannelLabel
                : row.IsDev
                    ? "本地插件"
                    : row.IsTesting
                        ? "测试版"
                        : "正式版";
            var channelColor = channelLabel switch
            {
                "本地插件" => KnownColor.MediumOrchid.Vector(),
                "测试版" => ImGuiColors.DalamudYellow,
                _ => ImGuiColors.HealerGreen,
            };

            ImGui.SameLine();
            ImGui.TextColored(channelColor, $"[{channelLabel}]");

            if (row.IsDev)
            {
                ImGui.SameLine();
                using (ImRaii.PushFont(InterfaceManager.IconFont))
                using (ImRaii.PushColor(ImGuiCol.Text, KnownColor.MediumOrchid.Vector()))
                    ImGui.Text(FontAwesomeIcon.Wrench.ToIconString());
                if (ImGui.IsItemHovered())
                    ImGui.SetTooltip("本地插件");
            }

            if (row.IsPinned)
            {
                ImGui.SameLine();
                using (ImRaii.PushFont(InterfaceManager.IconFont))
                using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudRed))
                    ImGui.Text(FontAwesomeIcon.Thumbtack.ToIconString());
                if (ImGui.IsItemHovered())
                    ImGui.SetTooltip("已置顶");
            }

            if (row.IsFavorite)
            {
                ImGui.SameLine();
                using (ImRaii.PushFont(InterfaceManager.IconFont))
                using (ImRaii.PushColor(ImGuiCol.Text, KnownColor.Gold.Vector()))
                    ImGui.Text(FontAwesomeIcon.Star.ToIconString());
                if (ImGui.IsItemHovered())
                    ImGui.SetTooltip("已收藏");
            }

            if (row.IsTestingExclusive)
            {
                ImGui.SameLine();
                ImGui.TextColored(ImGuiColors.DalamudYellow, "[仅限测试版]");
            }

            if (!string.IsNullOrEmpty(row.InternalName))
            {
                ImGui.TextColored(ImGuiColors.DalamudGrey2, $"内部名：{row.InternalName}");
                if (ImGui.IsItemHovered())
                {
                    ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                    ImGui.SetTooltip("点击复制内部名");
                }

                if (ImGui.IsItemClicked())
                    InstallerClipboard.Copy(row.InternalName, "内部名");
            }

            // 作者与下载量
            var authorLine = string.IsNullOrWhiteSpace(row.Author) ? "作者：未知" : $"作者：{row.Author}";
            if (!row.IsDev && row.DownloadCount > 0)
                authorLine += $"（{row.DownloadCount:N0} 次下载）";
            if (!string.IsNullOrWhiteSpace(row.DevNickname))
                authorLine += $"（{row.DevNickname}）";

            ImGui.TextColored(ImGuiColors.DalamudGrey2, authorLine);

            // 来源路径或可点击复制的友好仓库名
            if (row.IsDev)
            {
                var dllPath = string.IsNullOrEmpty(detail.DllPath) ? "开发版插件" : detail.DllPath;
                ImGui.TextColored(ImGuiColors.DalamudGrey3, $"来源：{dllPath}");
            }
            else
            {
                var repoName = !string.IsNullOrEmpty(detail.RepoDisplayName)
                    ? detail.RepoDisplayName
                    : PluginInstallerFormatting.FormatRepoDisplayName(row.RepoUrl);
                ImGui.TextColored(ImGuiColors.DalamudGrey3, $"来源：{repoName}");
                if (ImGui.IsItemHovered())
                {
                    ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                    ImGui.SetTooltip($"{row.RepoUrl}\n点击复制仓库链接");
                }

                if (ImGui.IsItemClicked())
                    InstallerClipboard.Copy(row.RepoUrl, "仓库链接");
            }

            if (detail.MemberPresetNames.Count > 0)
            {
                ImGui.TextColored(
                    ImGuiColors.TankBlue,
                    $"所属合集：{string.Join("、", detail.MemberPresetNames)}");
            }
        }
    }

    private void DrawWarningBanner(PluginDetailDto detail)
    {
        using var color = ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.ErrorForeground);
        ImGui.TextWrapped(detail.Summary.WarningText!);

        if (detail.Summary.RuntimeState is PluginState.LoadError or PluginState.UnloadError or PluginState.DependencyResolutionFailed)
        {
            if (ImGui.SmallButton("查看日志"))
                Service<DalamudInterface>.Get().OpenLogWindow();
        }
    }

    private void DrawActionBar(PluginDetailDto detail, bool isBusy)
    {
        var row = detail.Summary;

        if (row.IsInstalled)
        {
            // 启用/禁用开关
            var isEnabled = row.IsToggleChecked;
            if (!row.CanToggle || isBusy)
            {
                ImGuiComponents.DisabledToggleButton("##detail_toggle", isEnabled);
                if (ImGui.IsItemHovered())
                {
                    var reason = isBusy
                        ? "操作进行中，请稍候"
                        : !string.IsNullOrEmpty(row.ToggleDisabledReason)
                            ? row.ToggleDisabledReason
                            : !string.IsNullOrEmpty(row.WarningText)
                                ? row.WarningText
                                : "当前无法切换此插件状态";
                    ImGui.SetTooltip(reason);
                }
            }
            else if (ImGuiComponents.ToggleButton("##detail_toggle", ref isEnabled))
            {
                var cmd = this.backend.SubmitSetEnabled(row.PluginKey, isEnabled);
                if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                    this.modalsView.ShowError(cmd.ErrorMessage);
            }

            // 打开主界面 / 打开设置
            if (row.IsLoaded && row.HasMainUi)
            {
                ImGui.SameLine();
                if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.ArrowUpRightFromSquare, "打开"))
                    this.backend.OpenPluginMainUi(row.PluginKey);
            }

            if (row.IsLoaded && row.HasConfigUi)
            {
                ImGui.SameLine();
                if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Cog, "设置"))
                    this.backend.OpenPluginConfigUi(row.PluginKey);
            }

            // 更新按钮（禁用且有更新时旁附“更新并启用”）
            if (row.AvailableUpdateVersion != null && !row.IsDev)
            {
                ImGui.SameLine();
                using (ImRaii.Disabled(!row.CanUpdate || isBusy))
                using (ImRaii.PushColor(ImGuiCol.Button, ImGuiColors.TankBlue.WithAlpha(0.6f)))
                {
                    if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Download, $"更新至 v{row.AvailableUpdateVersion}"))
                    {
                        var cmd = this.backend.SubmitUpdate(row.PluginKey);
                        if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                            this.modalsView.ShowError(cmd.ErrorMessage);
                    }
                }

                if (!row.IsToggleChecked && row.CanUpdate && !isBusy)
                {
                    ImGui.SameLine();
                    using (ImRaii.PushColor(ImGuiCol.Button, ImGuiColors.HealerGreen.WithAlpha(0.45f)))
                    {
                        if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Play, "更新并启用"))
                        {
                            var cmd = this.backend.SubmitUpdateAndEnable(row.PluginKey);
                            if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                                this.modalsView.ShowError(cmd.ErrorMessage);
                        }
                    }
                }
            }

            // 删除/取消计划删除（本地插件仅移除加载路径，不删磁盘 DLL）
            ImGui.SameLine();
            using (ImRaii.Disabled(!row.CanDelete || isBusy))
            {
                var deleteClicked = row.IsDev
                    ? ImGuiComponents.IconButtonWithText(FontAwesomeIcon.TrashAlt, "移除本地插件")
                    : ImGuiComponents.IconButton("##detail_delete", FontAwesomeIcon.TrashAlt);
                if (deleteClicked)
                {
                    var cmd = this.backend.SubmitUninstall(row.PluginKey);
                    if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                        this.modalsView.ShowError(cmd.ErrorMessage);
                }
            }

            if (ImGui.IsItemHovered(ImGuiHoveredFlags.AllowWhenDisabled) && (!row.IsDev || isBusy || !row.CanDelete))
            {
                var tip = isBusy
                    ? "操作进行中，请稍候"
                    : !row.CanDelete
                        ? row.IsDev
                            ? "本地插件正在加载或卸载"
                            : "请先禁用此插件再删除"
                        : row.ScheduledForDeletion
                            ? "取消计划删除"
                            : row.RuntimeState is PluginState.Unloaded or PluginState.DependencyResolutionFailed
                                ? "删除插件"
                                : "在下次重启时删除插件";
                ImGui.SetTooltip(tip);
            }

            // 合集工具箱
            if (this.configuration.ProfilesEnabled && detail.SupportsProfiles)
            {
                ImGui.SameLine();
                const string profilePopupId = "##detail_profile_popup";
                if (ImGuiComponents.IconButton("##detail_profiles", FontAwesomeIcon.Toolbox))
                    ImGui.OpenPopup(profilePopupId);
                if (ImGui.IsItemHovered())
                    ImGui.SetTooltip("选择合集");

                this.DrawProfileChooserPopup(profilePopupId, detail);
            }
        }
        else
        {
            var installedFromOther = detail.InstalledFromOtherRepoName;
            if (!string.IsNullOrEmpty(installedFromOther))
            {
                using (ImRaii.Disabled())
                    ImGui.Button($"已从 {installedFromOther} 安装");
                if (ImGui.IsItemHovered(ImGuiHoveredFlags.AllowWhenDisabled))
                    ImGui.SetTooltip($"已从 {installedFromOther} 安装，请先卸载原插件");
            }
            else
            {
                // 未安装：安装按钮
                using (ImRaii.Disabled(!row.CanInstall || isBusy))
                using (ImRaii.PushColor(ImGuiCol.Button, ImGuiColors.DalamudRed.Darken(0.3f).Fade(0.45f)))
                {
                    if (ImGui.Button($"安装 v{row.VersionText}"))
                    {
                        var cmd = this.backend.SubmitInstall(row.RepoUrl, row.InternalName, row.IsTesting);
                        if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                            this.modalsView.ShowError(cmd.ErrorMessage);
                    }
                }

                if (this.configuration.DoPluginTest && row.HasTestingAvailable && !row.IsTesting)
                {
                    ImGui.SameLine();
                    using (ImRaii.Disabled(!row.CanInstallTesting || isBusy))
                    {
                        if (ImGui.Button("安装测试版"))
                        {
                            var cmd = this.backend.SubmitInstall(row.RepoUrl, row.InternalName, true);
                            if (!cmd.Success && !string.IsNullOrEmpty(cmd.ErrorMessage))
                                this.modalsView.ShowError(cmd.ErrorMessage);
                        }
                    }
                }
            }
        }

        // 通用辅助操作行
        if (DrawVisitRepoUrlButton(detail.RepoHomeUrl, true))
            ImGui.SameLine();

        if (ImGuiComponents.IconButton("##detail_copy_info", FontAwesomeIcon.Copy))
        {
            var info = this.backend.BuildPluginInfoText(row.PluginKey);
            if (!string.IsNullOrEmpty(info))
                InstallerClipboard.Copy(info, "插件信息");
        }

        if (ImGui.IsItemHovered())
            ImGui.SetTooltip("复制信息");

        ImGui.SameLine();

        if (detail.AcceptsFeedback && !row.IsOutdated)
        {
            if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Comment, "发送反馈"))
            {
                this.modalsView.ShowFeedbackModal(
                    row.PluginKey,
                    row.DisplayName,
                    detail.FeedbackMessage,
                    row.AvailableUpdateVersion != null,
                    row.IsTesting);
            }

            ImGui.SameLine();
        }

        // 收藏 / 置顶
        if (row.IsInstalled)
        {
            if (ImGuiComponents.IconButton("##detail_fav", FontAwesomeIcon.Star, row.IsFavorite ? ImGuiColors.DalamudYellow : null))
                this.backend.SetPluginFavorite(row.PluginKey, !row.IsFavorite);
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip(row.IsFavorite ? "取消收藏" : "收藏");

            ImGui.SameLine();
            if (ImGuiComponents.IconButton("##detail_pin", FontAwesomeIcon.Thumbtack, row.IsPinned ? ImGuiColors.DalamudRed : null))
                this.backend.SetPluginPinned(row.PluginKey, !row.IsPinned);
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip(row.IsPinned ? "取消置顶" : "置顶");

            ImGui.SameLine();
        }

        // 文件夹快捷按钮
        if (this.configuration.DevMode == true && row.IsInstalled)
        {
            if (ImGuiComponents.IconButton("##detail_dir_plugin", FontAwesomeIcon.FolderOpen))
                this.backend.OpenPluginFolder(row.PluginKey, "plugin");
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("打开插件文件夹");
            ImGui.SameLine();
        }

        if (detail.HasConfigFile)
        {
            if (ImGuiComponents.IconButton("##detail_dir_cfgfile", FontAwesomeIcon.FileCode))
                this.backend.OpenPluginFolder(row.PluginKey, "configFile");
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("打开配置文件");
            ImGui.SameLine();
        }

        if (detail.HasConfigDir)
        {
            if (ImGuiComponents.IconButton("##detail_dir_cfgdir", FontAwesomeIcon.Folder))
                this.backend.OpenPluginFolder(row.PluginKey, "configDir");
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("打开配置文件夹");
            ImGui.SameLine();
        }

        if (ImGuiComponents.IconButton("##detail_reset_cfg", FontAwesomeIcon.Eraser))
            this.modalsView.ShowResetConfigModal(row.PluginKey, row.DisplayName, detail.TestingOptIn);
        if (ImGui.IsItemHovered())
            ImGui.SetTooltip(row.IsInstalled ? "重置数据并重载插件" : "重置数据");

        // 测试版接收开关（仅在开启 DoPluginTest 时显示）
        if (this.configuration.DoPluginTest && row.IsInstalled && !row.IsDev)
        {
            var optIn = detail.TestingOptIn;
            using (ImRaii.Disabled(row.IsTestingExclusive))
            {
                if (ImGui.Checkbox("接收测试版", ref optIn))
                {
                    var res = this.backend.SetTestingOptIn(row.PluginKey, optIn);
                    if (!res.Success && !string.IsNullOrEmpty(res.ErrorMessage))
                        this.modalsView.ShowError(res.ErrorMessage);
                    else if (res.ShouldWarnDowngrade)
                        this.modalsView.ShowTestingDowngradeWarning();
                }
            }
        }
    }

    private void DrawProfileChooserPopup(string popupId, PluginDetailDto detail)
    {
        using var popup = ImRaii.Popup(popupId);
        if (!popup)
            return;

        var profiles = detail.Profiles;
        if (profiles.Count == 0)
        {
            ImGui.TextColored(ImGuiColors.DalamudGrey, "没有合集，请在“插件合集”中添加");
        }
        else
        {
            for (var i = 0; i < profiles.Count; i++)
            {
                var p = profiles[i];
                var inProfile = p.IsPluginEnabledInProfile;
                if (ImGui.Checkbox($"{p.ProfileName}##prof_{p.ProfileGuid:N}", ref inProfile))
                    this.backend.TogglePluginInProfile(detail.Summary.PluginKey, p.ProfileGuid, inProfile);
            }
        }

        ImGui.Separator();
        if (ImGuiComponents.IconButtonWithText(FontAwesomeIcon.Times, "从所有合集中移除"))
            this.backend.RemovePluginFromAllCustomProfiles(detail.Summary.PluginKey);
    }

    private void DrawDevSection(PluginDetailDto detail)
    {
        ImGui.Separator();
        ImGui.Text("开发版选项"u8);

        var greenColor = new Vector4(0x5C, 0xB8, 0x5C, 0xFF) / 0xFF;
        var redColor = new Vector4(0xD9, 0x53, 0x4F, 0xFF) / 0xFF;

        {
            var col = detail.DevStartOnBoot ? greenColor : redColor;
            if (ImGuiComponents.IconButton("##dev_boot", FontAwesomeIcon.PowerOff, col, col, col))
                this.backend.SetDevPluginOptions(detail.Summary.PluginKey, startOnBoot: !detail.DevStartOnBoot);

            if (ImGui.IsItemHovered())
            {
                var tip = detail.MemberPresetNames.Count > 0
                    ? $"启动时自动加载\n所属合集：{string.Join("、", detail.MemberPresetNames)}"
                    : "启动时自动加载";
                ImGui.SetTooltip(tip);
            }
        }

        ImGui.SameLine();
        {
            var col = detail.DevAutoReload ? greenColor : redColor;
            if (ImGuiComponents.IconButton("##dev_reload", FontAwesomeIcon.SyncAlt, col, col, col))
                this.backend.SetDevPluginOptions(detail.Summary.PluginKey, autoReload: !detail.DevAutoReload);
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("自动重新加载");
        }

        ImGui.SameLine();
        {
            var col = detail.DevNotifyErrors ? greenColor : redColor;
            if (ImGuiComponents.IconButton("##dev_err", FontAwesomeIcon.Bolt, col, col, col))
                this.backend.SetDevPluginOptions(detail.Summary.PluginKey, notifyErrors: !detail.DevNotifyErrors);
            if (ImGui.IsItemHovered())
                ImGui.SetTooltip("当此插件产生错误时显示 Dalamud 通知");
        }

        if (!string.IsNullOrEmpty(detail.WorkingPluginIdText))
            ImGui.TextColored(ImGuiColors.DalamudGrey, $"插件生效标识符：{detail.WorkingPluginIdText}");
        if (!string.IsNullOrEmpty(detail.SanitizedNamespace))
            ImGui.TextColored(ImGuiColors.DalamudGrey, $"命名空间：{detail.SanitizedNamespace}");

        // 校验警告
        if (!detail.Summary.IsLoaded)
        {
            ImGui.TextColoredWrapped(ImGuiColors.DalamudGrey, "加载后可显示开发警告。"u8);
        }
        else if (detail.DevIssues.Count == 0)
        {
            using (ImRaii.PushFont(InterfaceManager.IconFont))
                ImGui.TextColored(ImGuiColors.SuccessForeground, FontAwesomeIcon.Check.ToIconString());
            ImGui.SameLine();
            ImGui.TextColoredWrapped(ImGuiColors.SuccessForeground, "无开发警告。"u8);
        }
        else
        {
            var activeCount = detail.DevIssues.Count(i => !i.IsDismissed);
            var label = activeCount > 0
                ? $"共 {activeCount} 条开发警告。"
                : $"已忽略 {detail.DevIssues.Count} 条开发警告。";

            using var textCol = ImRaii.PushColor(ImGuiCol.Text, activeCount > 0 ? ImGuiColors.WarningForeground : ImGuiColors.DalamudGrey);
            using var tree = ImRaii.TreeNode($"{label}###detailValidationIssues");
            if (tree)
            {
                foreach (var issue in detail.DevIssues)
                {
                    if (!issue.IsDismissed)
                    {
                        using (ImRaii.PushColor(ImGuiCol.Text, ImGuiColors.DalamudWhite))
                        {
                            if (ImGuiComponents.IconButton($"##dismiss_{issue.TypeName}", FontAwesomeIcon.TimesCircle))
                                this.backend.DismissDevValidationIssue(detail.Summary.PluginKey, issue.TypeName);
                            if (ImGui.IsItemHovered())
                                ImGui.SetTooltip("忽略");
                        }

                        ImGui.SameLine();
                    }

                    var (icon, color) = issue.Severity switch
                    {
                        "Fatal" => (FontAwesomeIcon.TimesCircle, ImGuiColors.ErrorForeground),
                        "Warning" => (FontAwesomeIcon.ExclamationTriangle, ImGuiColors.WarningForeground),
                        "Information" => (FontAwesomeIcon.InfoCircle, ImGuiColors.InfoForeground),
                        _ => (FontAwesomeIcon.InfoCircle, ImGuiColors.DalamudGrey),
                    };

                    using (ImRaii.PushColor(ImGuiCol.Text, color))
                    using (ImRaii.PushFont(InterfaceManager.IconFont))
                        ImGui.Text(icon.ToIconString());

                    ImGui.SameLine();
                    using (ImRaii.PushColor(ImGuiCol.Text, issue.IsDismissed ? ImGuiColors.DalamudGrey : ImGuiColors.DalamudWhite))
                        ImGui.TextWrapped(issue.Description);
                }
            }
        }
    }

    private void DrawCommandsSection(PluginDetailDto detail)
    {
        ImGui.Text("已加载指令"u8);
        ImGui.Separator();
        for (var i = 0; i < detail.Commands.Count; i++)
        {
            var cmd = detail.Commands[i];
            if (string.IsNullOrEmpty(cmd.Command))
                continue;

            using var cmdId = ImRaii.PushId(i);
            ImGui.TextColored(ImGuiColors.TankBlue, cmd.Command);
            if (ImGui.IsItemHovered())
            {
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                ImGui.SetTooltip($"点击复制指令：{cmd.Command}");
            }

            if (ImGui.IsItemClicked())
                InstallerClipboard.Copy(cmd.Command, $"指令 {cmd.Command}");

            if (!string.IsNullOrWhiteSpace(cmd.HelpMessage))
            {
                ImGui.SameLine();
                ImGui.TextWrapped($"→ {cmd.HelpMessage}");
            }
        }
    }

    private bool DrawScreenshots(PluginDetailDto detail)
    {
        var row = detail.Summary;
        var imageSource = new PluginImageSource(
            row.InternalName,
            row.InternalName,
            row.IconUrl,
            detail.ImageUrls,
            row.Dip17Channel,
            row.DevPluginDirectory);
        var hasImages = this.imageCache.TryGetImages(in imageSource, out var imageTextures);
        if (!hasImages || imageTextures.All(x => x == null))
            return false;

        const float thumbFactor = 2.7f;
        const int scrollBarSize = 15;
        var scale = ImGuiHelpers.GlobalScale;

        using var sbSize = ImRaii.PushStyle(ImGuiStyleVar.ScrollbarSize, scrollBarSize);
        using var sbBg = ImRaii.PushColor(ImGuiCol.ScrollbarBg, Vector4.Zero);

        var stripHeight = (PluginImageCache.PluginImageHeight / thumbFactor * scale) + scrollBarSize;
        using var strip = ImRaii.Child(
            "##detail_image_strip"u8,
            new Vector2(-1, stripHeight),
            false,
            ImGuiWindowFlags.HorizontalScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground);

        if (!strip)
            return false;

        for (var i = 0; i < imageTextures.Length; i++)
        {
            var image = imageTextures[i];
            if (image == null)
                continue;

            var popupId = $"##detail_img_popup_{i}";

            float xAct = image.Width;
            float yAct = image.Height;
            const float xMax = PluginImageCache.PluginImageWidth;
            const float yMax = PluginImageCache.PluginImageHeight;

            if (xAct < xMax && yAct < yMax)
            {
                var upScale = MathF.Min(xMax / xAct, yMax / yAct);
                xAct *= upScale;
                yAct *= upScale;
            }

            var thumbSize = ImGuiHelpers.ScaledVector2(xAct / thumbFactor, yAct / thumbFactor);
            var openThisPopup = false;
            using (ImRaii.PushId(i))
            using (ImRaii.PushStyle(ImGuiStyleVar.FramePadding, Vector2.Zero))
            {
                if (ImGui.ImageButton(image.Handle, thumbSize))
                    openThisPopup = true;
            }

            if (openThisPopup)
            {
                this.activeScreenshotPopupId = popupId;
                ImGui.OpenPopup(popupId);
            }

            if (this.activeScreenshotPopupId == popupId)
            {
                using var p1 = ImRaii.PushStyle(ImGuiStyleVar.PopupBorderSize, 0f);
                using var p2 = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, Vector2.Zero);
                using var p3 = ImRaii.PushStyle(ImGuiStyleVar.FramePadding, Vector2.Zero);

                if (ImGui.BeginPopup(popupId))
                {
                    var vp = ImGui.GetMainViewport().WorkSize * 0.85f;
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
                        this.activeScreenshotPopupId = null;
                        ImGui.CloseCurrentPopup();
                    }

                    ImGui.EndPopup();
                }
                else
                {
                    this.activeScreenshotPopupId = null;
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
}
