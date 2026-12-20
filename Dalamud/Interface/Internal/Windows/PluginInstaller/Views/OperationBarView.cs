using System.Collections.Generic;
using System.Numerics;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Components;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件安装器底部非阻塞任务栏与任务队列浮层视图。
/// </summary>
internal sealed class OperationBarView
{
    private const string OpsPopupId = "##XlInstallerOpsPopup";

    private readonly PluginInstallerBackend backend;
    private readonly DalamudConfiguration configuration;
    private readonly InstallerModalsView modalsView;

    /// <summary>
    /// Initializes a new instance of the <see cref="OperationBarView"/> class.
    /// </summary>
    /// <param name="backend">安装器后端协调器。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="modalsView">弹窗视图。</param>
    public OperationBarView(
        PluginInstallerBackend backend,
        DalamudConfiguration configuration,
        InstallerModalsView modalsView)
    {
        this.backend = backend;
        this.configuration = configuration;
        this.modalsView = modalsView;
    }

    /// <summary>
    /// 判断操作快照是否处于活跃（非终态）阶段。
    /// </summary>
    /// <param name="stage">操作阶段。</param>
    /// <returns>若仍在排队或执行中则为 <see langword="true"/>。</returns>
    public static bool IsActiveStage(PluginOperationStage stage) =>
        stage is not (PluginOperationStage.Completed or PluginOperationStage.Failed or PluginOperationStage.Canceled);

    /// <summary>
    /// 绘制插件操作进度条（已知总大小用确定进度，未知用脉冲动画）。
    /// </summary>
    /// <param name="operation">操作快照。</param>
    /// <param name="size">进度条尺寸。</param>
    /// <param name="overlay">覆盖文本；可为空。</param>
    public static void DrawOperationProgressBar(PluginOperationSnapshot operation, Vector2 size, string? overlay = null)
    {
        var fraction = operation.Stage switch
        {
            PluginOperationStage.Completed => 1f,
            PluginOperationStage.Downloading => operation.Download?.Fraction,
            _ => null,
        };

        if (fraction.HasValue)
        {
            ImGui.ProgressBar(fraction.Value, size, overlay ?? string.Empty);
            return;
        }

        // 不确定进度条：使用窗口绘制列表画平滑脉冲滑块
        var min = ImGui.GetCursorScreenPos();
        var actualWidth = size.X < 0f ? MathF.Max(1f, ImGui.GetContentRegionAvail().X) : size.X;
        var actualHeight = size.Y <= 0f ? ImGui.GetFrameHeight() : size.Y;
        var max = min + new Vector2(actualWidth, actualHeight);
        var drawList = ImGui.GetWindowDrawList();
        var rounding = ImGui.GetStyle().FrameRounding;

        var bgCol = ImGui.GetColorU32(ImGuiCol.FrameBg);
        var fillCol = operation.Stage == PluginOperationStage.Failed
            ? ImGui.ColorConvertFloat4ToU32(ImGuiColors.ErrorBackground)
            : ImGui.GetColorU32(ImGuiCol.PlotHistogram);

        drawList.AddRectFilled(min, max, bgCol, rounding);

        if (IsActiveStage(operation.Stage))
        {
            var t = (float)(ImGui.GetTime() * 0.75 % 1.0);
            var barWidth = actualWidth * 0.35f;
            var startX = min.X + ((actualWidth + barWidth) * t) - barWidth;
            var segMinX = MathF.Max(min.X, startX);
            var segMaxX = MathF.Min(max.X, startX + barWidth);
            if (segMaxX > segMinX)
                drawList.AddRectFilled(new Vector2(segMinX, min.Y), new Vector2(segMaxX, max.Y), fillCol, rounding);
        }

        if (!string.IsNullOrEmpty(overlay))
        {
            var textSize = ImGui.CalcTextSize(overlay);
            var textPos = new Vector2(
                min.X + MathF.Max(4f, (actualWidth - textSize.X) * 0.5f),
                min.Y + ((actualHeight - textSize.Y) * 0.5f));
            drawList.PushClipRect(min, max, true);
            drawList.AddText(textPos, ImGui.GetColorU32(ImGuiCol.Text), overlay);
            drawList.PopClipRect();
        }

        ImGui.Dummy(new Vector2(actualWidth, actualHeight));
    }

    /// <summary>
    /// 获取底部任务栏推荐高度。
    /// </summary>
    /// <returns>高度（像素）。</returns>
    public static float GetBarHeight()
    {
        var style = ImGui.GetStyle();
        return ImGui.GetFrameHeight() + (style.ItemSpacing.Y * 2f) + (4f * ImGuiHelpers.GlobalScale);
    }

    /// <summary>
    /// 绘制底部非阻塞任务栏及任务浮层。
    /// </summary>
    /// <param name="result">当前列表查询快照。</param>
    /// <param name="operations">当前全部操作快照。</param>
    /// <param name="isRepositoriesPage">当前是否处于插件仓库管理页面。</param>
    /// <param name="onOpenRepositories">点击“插件仓库”按钮时的回调。</param>
    public void Draw(
        PluginListResult result,
        IReadOnlyList<PluginOperationSnapshot> operations,
        bool isRepositoriesPage,
        Action onOpenRepositories)
    {
        ImGui.Separator();

        var style = ImGui.GetStyle();
        var scale = ImGuiHelpers.GlobalScale;
        var rowStartX = ImGui.GetCursorPosX();
        var availWidth = ImGui.GetContentRegionAvail().X;

        // 左侧主要动作按钮：[全部更新] [刷新] [扫描本地插件] [插件仓库] [Dalamud 设置]
        this.DrawUpdateAllButton(result);

        ImGui.SameLine();
        using (ImRaii.Disabled(!this.backend.ReposReady))
        {
            if (ImGui.Button(this.backend.ReposReady ? "刷新" : "刷新中……"))
                this.backend.RefreshAllRepos(true);
        }

        ImGui.SameLine();
        if (ImGui.Button("扫描本地插件"))
            this.backend.ScanDevPlugins();

        var failedRepoCount = 0;
        for (var i = 0; i < result.Repos.Count; i++)
        {
            if (result.Repos[i].State == PluginRepositoryState.Fail)
                failedRepoCount++;
        }

        var reposLabel = failedRepoCount > 0 ? $"插件仓库 ({failedRepoCount})" : "插件仓库";
        Vector4? reposBtnCol = isRepositoriesPage
            ? ImGuiColors.TankBlue with { W = 0.55f }
            : failedRepoCount > 0
                ? ImGuiColors.ErrorBackground with { W = 0.65f }
                : null;

        ImGui.SameLine();
        using (ImRaii.PushColor(ImGuiCol.Button, reposBtnCol))
        {
            if (ImGui.Button(reposLabel))
                onOpenRepositories();
        }

        ImGui.SameLine();
        if (ImGui.Button("Dalamud 设置"))
            Service<DalamudInterface>.Get().OpenSettings();

        // 计算任务摘要（仅关注进行中与失败项）
        var activeCount = 0;
        var downloadingCount = 0;
        var failedCount = 0;
        var totalSpeed = 0d;

        for (var i = 0; i < operations.Count; i++)
        {
            var op = operations[i];
            if (IsActiveStage(op.Stage))
            {
                activeCount++;
                if (op.Stage == PluginOperationStage.Downloading)
                {
                    downloadingCount++;
                    if (op.Download is { BytesPerSecond: > 0 } dl)
                        totalSpeed += dl.BytesPerSecond;
                }
            }
            else if (op.Stage == PluginOperationStage.Failed)
            {
                failedCount++;
            }
        }

        var leftEndX = ImGui.GetItemRectMax().X - ImGui.GetWindowPos().X + ImGui.GetScrollX();
        var rightEdgeX = rowStartX + availWidth;
        var rightBudget = rightEdgeX - leftEndX - style.ItemSpacing.X;

        // 右侧任务汇总与可展开队列按钮（空闲时不显示）
        if (rightBudget > 60f * scale && (activeCount > 0 || failedCount > 0))
        {
            var summaryText = BuildSummaryText(activeCount, downloadingCount, totalSpeed);
            var toggleLabel = activeCount > 0
                ? $"任务 ({activeCount})"
                : $"{failedCount} 个失败";

            var toggleBtnWidth = ImGui.CalcTextSize(toggleLabel).X + (style.FramePadding.X * 2f);
            var summaryTextWidth = summaryText.Length > 0 ? ImGui.CalcTextSize(summaryText).X : 0f;
            var groupWidth = toggleBtnWidth + (summaryTextWidth > 0f && activeCount > 0 ? summaryTextWidth + style.ItemSpacing.X : 0f);
            var anchorX = MathF.Max(leftEndX + style.ItemSpacing.X, rightEdgeX - groupWidth);

            if (activeCount > 0 && summaryTextWidth > 0f && rightBudget > groupWidth + (8f * scale))
            {
                ImGui.SameLine(anchorX);
                ImGui.TextColored(ImGuiColors.DalamudGrey, summaryText);
                ImGui.SameLine();
            }
            else
            {
                ImGui.SameLine(MathF.Max(leftEndX + style.ItemSpacing.X, rightEdgeX - toggleBtnWidth));
            }

            Vector4? btnCol = failedCount > 0 && activeCount == 0
                ? ImGuiColors.ErrorBackground
                : activeCount > 0
                    ? ImGuiColors.InfoBackground
                    : null;

            using (ImRaii.PushColor(ImGuiCol.Button, btnCol))
            {
                if (ImGui.Button(toggleLabel))
                    ImGui.OpenPopup(OpsPopupId);
            }

            var btnMin = ImGui.GetItemRectMin();
            var btnMax = ImGui.GetItemRectMax();
            ImGui.SetNextWindowPos(new Vector2(btnMax.X, btnMin.Y - (4f * scale)), ImGuiCond.Appearing, new Vector2(1f, 1f));
            ImGui.SetNextWindowSize(ImGuiHelpers.ScaledVector2(460, 320), ImGuiCond.Appearing);

            this.DrawOperationsPopup(operations);
        }
    }

    private static string BuildSummaryText(
        int activeCount,
        int downloadingCount,
        double totalSpeed)
    {
        if (activeCount <= 0)
            return string.Empty;

        var rateText = PluginInstallerFormatting.FormatTransferRate(totalSpeed);
        if (downloadingCount > 0)
        {
            return rateText.Length > 0
                ? $"正在下载 {downloadingCount} 项 · {rateText}"
                : $"正在下载 {downloadingCount} 项";
        }

        return $"正在处理 {activeCount} 项";
    }

    private void DrawUpdateAllButton(PluginListResult result)
    {
        if (result.SafeMode)
        {
            ImGuiComponents.DisabledButton("安全模式");
            return;
        }

        if (!this.backend.IsReady)
        {
            ImGuiComponents.DisabledButton("全部更新");
            return;
        }

        if (this.backend.IsCheckingUpdatesAll)
        {
            ImGuiComponents.DisabledButton("检查更新中……");
            return;
        }

        var hasUpdates = result.ReadyUpdatableCount > 0;
        var label = hasUpdates
            ? $"全部更新 ({result.ReadyUpdatableCount})"
            : "全部更新";

        Vector4? btnCol = hasUpdates ? ImGuiColors.TankBlue with { W = 0.55f } : null;
        Vector4? hoverCol = hasUpdates ? ImGuiColors.TankBlue with { W = 0.68f } : null;
        Vector4? activeCol = hasUpdates ? ImGuiColors.TankBlue with { W = 0.80f } : null;

        using (ImRaii.PushColor(ImGuiCol.Button, btnCol))
        using (ImRaii.PushColor(ImGuiCol.ButtonHovered, hoverCol))
        using (ImRaii.PushColor(ImGuiCol.ButtonActive, activeCol))
        {
            if (ImGui.Button(label))
            {
                var cmdResult = this.backend.SubmitUpdateAll(this.configuration.UpdateDisabledPluginsOnManualUpdate);
                if (!cmdResult.Success && !string.IsNullOrEmpty(cmdResult.ErrorMessage))
                    this.modalsView.ShowError(cmdResult.ErrorMessage);
            }
        }
    }

    private void DrawOperationsPopup(IReadOnlyList<PluginOperationSnapshot> operations)
    {
        using var popup = ImRaii.Popup(OpsPopupId);
        if (!popup)
            return;

        var visibleOps = new List<PluginOperationSnapshot>();
        var hasFailed = false;
        for (var i = 0; i < operations.Count; i++)
        {
            var candidate = operations[i];
            if (IsActiveStage(candidate.Stage))
            {
                visibleOps.Add(candidate);
            }
            else if (candidate.Stage == PluginOperationStage.Failed)
            {
                visibleOps.Add(candidate);
                hasFailed = true;
            }
        }

        if (visibleOps.Count == 0)
        {
            ImGui.CloseCurrentPopup();
            return;
        }

        var scale = ImGuiHelpers.GlobalScale;
        ImGui.Text("任务队列"u8);

        if (hasFailed)
        {
            ImGui.SameLine();
            var clearLabel = "清除失败";
            var clearWidth = ImGui.CalcTextSize(clearLabel).X + (ImGui.GetStyle().FramePadding.X * 2f);
            var availX = ImGui.GetContentRegionAvail().X;
            if (availX > clearWidth + (8f * scale))
                ImGui.SameLine(ImGui.GetCursorPosX() + availX - clearWidth);

            if (ImGui.SmallButton(clearLabel))
                this.backend.ClearFinishedOperations();
        }

        ImGui.Separator();

        using var child = ImRaii.Child("##XlInstallerOpsScroll"u8, new Vector2(-1, MathF.Min(260f * scale, ImGui.GetContentRegionAvail().Y)), false);
        if (!child)
            return;

        for (var i = 0; i < visibleOps.Count; i++)
        {
            var op = visibleOps[i];
            using var id = ImRaii.PushId(op.OperationId.ToString("N"));

            var kindLabel = PluginInstallerFormatting.FormatOperationKindLabel(op.Kind);
            var title = kindLabel.Length > 0 ? $"[{kindLabel}] {op.DisplayName}" : op.DisplayName;
            ImGui.TextUnformatted(title);

            var isActive = IsActiveStage(op.Stage);
            var progressText = op.Stage == PluginOperationStage.Failed
                ? PluginInstallerFormatting.ExtractFirstLine(op.ErrorMessage ?? "操作失败", 48)
                : PluginInstallerFormatting.FormatOperationProgressText(op.Stage, op.Download);

            var buttonAreaWidth = 0f;
            if (op.CanCancel && isActive)
                buttonAreaWidth += 48f * scale;
            if (op.CanRetry && op.Stage == PluginOperationStage.Failed)
                buttonAreaWidth += 48f * scale;
            if (op.Stage == PluginOperationStage.Failed)
                buttonAreaWidth += 48f * scale;

            var barWidth = MathF.Max(80f * scale, ImGui.GetContentRegionAvail().X - buttonAreaWidth - (8f * scale));
            DrawOperationProgressBar(op, new Vector2(barWidth, 18f * scale), progressText);

            if (op.Stage == PluginOperationStage.Failed && !string.IsNullOrEmpty(op.ErrorMessage) && ImGui.IsItemHovered())
                ImGui.SetTooltip(op.ErrorMessage);

            if (op.CanCancel && isActive)
            {
                ImGui.SameLine();
                if (ImGui.SmallButton("取消"))
                    this.backend.CancelOperation(op.OperationId);
            }

            if (op.CanRetry && op.Stage == PluginOperationStage.Failed)
            {
                ImGui.SameLine();
                if (ImGui.SmallButton("重试"))
                    this.backend.RetryOperation(op.OperationId);
            }

            if (op.Stage == PluginOperationStage.Failed)
            {
                ImGui.SameLine();
                if (ImGui.SmallButton("日志"))
                    Service<DalamudInterface>.Get().OpenLogWindow();
            }

            if (i < visibleOps.Count - 1)
                ImGui.Separator();
        }
    }
}
