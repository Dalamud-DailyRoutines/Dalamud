using System.Collections.Generic;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
///     底部任务栏：仅在有值得关注的任务时出现，点击可展开任务列表。
/// </summary>
internal sealed class OperationBarView
{
    private readonly PluginOperationService        operations;
    private readonly List<PluginOperationSnapshot> visibleOperations = [];
    private readonly InstallerTransition           reveal            = new(0.18f);

    /// <summary>
    ///     Initializes a new instance of the <see cref="OperationBarView" /> class.
    /// </summary>
    /// <param name="inOperations">插件操作服务。</param>
    public OperationBarView(PluginOperationService inOperations) =>
        operations = inOperations ?? throw new ArgumentNullException(nameof(inOperations));

    /// <summary>
    ///     判断操作是否处于活跃（非终态）阶段。
    /// </summary>
    /// <param name="stage">操作阶段。</param>
    /// <returns>若仍在排队或执行中则为 <see langword="true" />。</returns>
    public static bool IsActiveStage(PluginOperationStage stage) =>
        stage is not (PluginOperationStage.Completed or PluginOperationStage.Failed or PluginOperationStage.Canceled);

    /// <summary>
    ///     获取确定的下载进度。
    /// </summary>
    /// <param name="operation">操作快照。</param>
    /// <returns>进度；不在下载或总大小未知时为空。</returns>
    public static float? GetDownloadFraction(PluginOperationSnapshot operation) =>
        operation.Stage == PluginOperationStage.Downloading && operation.Download?.Fraction is { } fraction ?
            fraction :
            null;

    /// <summary>
    ///     Gets 任务栏完全出现时的高度（像素）。
    /// </summary>
    private static float FullHeight => MathF.Max(BASE_HEIGHT * InstallerTheme.Scale, InstallerTheme.ControlHeight + (6f * InstallerTheme.Scale));

    /// <summary>
    ///     更新可见任务并返回本帧任务栏高度；没有需要展示的任务时逐渐收至 0。
    /// </summary>
    /// <param name="operations">全部操作快照。</param>
    /// <returns>高度（像素）。</returns>
    public float Update(IReadOnlyList<PluginOperationSnapshot> operations)
    {
        visibleOperations.Clear();
        var now = DateTimeOffset.UtcNow;

        foreach (var operation in operations)
        {
            var isVisible = operation.Stage == PluginOperationStage.Failed ||
                            (IsActiveStage(operation.Stage) &&
                             (operation.Kind is PluginOperationKind.Install or PluginOperationKind.Update ||
                              now - operation.StartedAtUtc > QuickOperationGrace));
            if (isVisible)
                visibleOperations.Add(operation);
        }

        return MathF.Round
        (
            FullHeight *
            reveal.MoveTo
            (
                visibleOperations.Count > 0 ?
                    1f :
                    0f
            )
        );
    }

    /// <summary>
    ///     绘制任务栏。须在 <see cref="Update" /> 返回非零高度时调用；内容按完整高度排版，由调用方裁剪。
    /// </summary>
    /// <param name="min">任务栏左上角（屏幕坐标）。</param>
    /// <param name="width">任务栏宽度。</param>
    public void Draw(Vector2 min, float width)
    {
        if (visibleOperations.Count == 0)
            return;

        var                      size        = new Vector2(width, FullHeight);
        PluginOperationSnapshot? current     = null;
        var                      activeCount = 0;
        var                      failedCount = 0;
        var                      totalSpeed  = 0d;

        foreach (var operation in visibleOperations)
        {
            if (operation.Stage == PluginOperationStage.Failed)
            {
                failedCount++;
                continue;
            }

            activeCount++;
            if (current == null || (current.Stage != PluginOperationStage.Downloading && operation.Stage == PluginOperationStage.Downloading))
                current = operation;
            if (operation is { Stage: PluginOperationStage.Downloading, Download: { } download })
                totalSpeed += download.BytesPerSecond;
        }

        var scale    = InstallerTheme.Scale;
        var drawList = ImGui.GetWindowDrawList();
        var centerY  = min.Y   + (size.Y                       * 0.5f);
        var textY    = centerY - (ImGui.GetTextLineHeight()    * 0.5f);
        var controlY = centerY - (InstallerTheme.ControlHeight * 0.5f);

        const string DETAILS_LABEL = "查看任务";

        var right = min.X + size.X - (8f * scale) - InstallerWidgets.GetButtonWidth(DETAILS_LABEL);
        ImGui.SetCursorScreenPos(new Vector2(right, controlY));
        if (InstallerWidgets.Button("##tasks", DETAILS_LABEL, ButtonKind.Ghost))
            ImGui.OpenPopup(POPUP_ID);
        DrawPopup(new Vector2(min.X + size.X - (8f * scale), min.Y - (4f * scale)));

        if (activeCount == 0)
        {
            const string CLEAR_LABEL = "清除";
            right -= InstallerWidgets.GetButtonWidth(CLEAR_LABEL);
            ImGui.SetCursorScreenPos(new Vector2(right, controlY));
            if (InstallerWidgets.Button("##clear_failed", CLEAR_LABEL, ButtonKind.Ghost))
                operations.ClearFinishedOperations();
        }

        var x = min.X + (14f * scale);
        var (icon, color) = current == null ?
                                (FontAwesomeIcon.ExclamationTriangle, InstallerTheme.Error) :
                                (FontAwesomeIcon.Download, InstallerTheme.AccentText);
        InstallerWidgets.DrawIcon(drawList, icon, new Vector2(x + (7f * InstallerTheme.GlyphScale), centerY), color);
        x += 24f * InstallerTheme.GlyphScale;

        if (current == null)
        {
            Append($"{failedCount}个任务失败", InstallerTheme.Text, size.X);
            return;
        }

        var kind = PluginInstallerFormatting.FormatOperationKindLabel(current.Kind);
        Append($"正在{(kind.Length > 0 ? kind : "处理")} {current.DisplayName}", InstallerTheme.Text, size.X * 0.4f);
        if (activeCount > 1)
            Append($"另有{activeCount - 1}项", InstallerTheme.TextMuted, size.X);
        if (failedCount > 0)
            Append($"{failedCount}项失败", InstallerTheme.Error, size.X);

        var rate = PluginInstallerFormatting.FormatTransferRate(totalSpeed);

        if (rate.Length > 0)
        {
            var rateWidth = ImGui.CalcTextSize(rate).X;

            if (right - rateWidth - (12f * scale) > x)
            {
                right -= rateWidth + (8f * scale);
                drawList.AddText(new Vector2(right, textY), InstallerTheme.U32(InstallerTheme.TextSecondary), rate);
                right -= 12f * scale;
            }
        }

        if (GetDownloadFraction(current) is { } fraction && right - x > 60f * scale)
        {
            var height = 4f * scale;
            InstallerWidgets.DrawProgressLine(drawList, new Vector2(x, centerY - (height * 0.5f)), new Vector2(right - x, height), fraction);
        }

        return;

        void Append(string text, Vector4 textColor, float maxWidth)
        {
            var fitted = InstallerText.Fit(text, MathF.Min(maxWidth, right - x - (8f * scale)));
            if (fitted.Text == null)
                return;

            drawList.AddText(new Vector2(x, textY), InstallerTheme.U32(textColor), fitted.Text);
            x += fitted.Width + (12f * scale);
        }
    }

    private void DrawPopup(Vector2 bottomRight)
    {
        ImGui.SetNextWindowPos(bottomRight, ImGuiCond.Always, Vector2.One);
        ImGui.SetNextWindowSize(new Vector2(440f * InstallerTheme.Scale, 0f));
        using var style = InstallerWidgets.PushMenuStyle();
        using var popup = ImRaii.Popup(POPUP_ID);
        if (!popup)
            return;

        if (visibleOperations.Count == 0)
        {
            ImGui.CloseCurrentPopup();
            return;
        }

        var          scale       = InstallerTheme.Scale;
        var          hasFailed   = visibleOperations.Exists(x => x.Stage == PluginOperationStage.Failed);
        const string CLEAR_LABEL = "清除失败项";
        InstallerWidgets.PageTitle
        (
            "任务",
            $"{visibleOperations.Count}",
            ImGui.GetContentRegionAvail().X -
            (hasFailed ?
                 InstallerWidgets.GetButtonWidth(CLEAR_LABEL) + (8f * scale) :
                 0f)
        );

        if (hasFailed)
        {
            ImGui.SameLine();
            if (InstallerWidgets.Button("##clear", CLEAR_LABEL, ButtonKind.Ghost))
                operations.ClearFinishedOperations();
        }

        var       rowHeight  = 50f * scale;
        var       listHeight = MathF.Min(rowHeight * 6f, rowHeight * visibleOperations.Count);
        using var spacing    = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, Vector2.Zero);
        using var list       = ImRaii.Child("##XlInstallerOpsScroll"u8, new Vector2(-1, listHeight), false);
        if (!list)
            return;

        foreach (var operation in visibleOperations)
            DrawPopupRow(operation, rowHeight);
    }

    private void DrawPopupRow(PluginOperationSnapshot operation, float height)
    {
        using var id       = ImRaii.PushId(operation.OperationId.ToString("N"));
        var       scale    = InstallerTheme.Scale;
        var       start    = ImGui.GetCursorScreenPos();
        var       width    = ImGui.GetContentRegionAvail().X;
        var       drawList = ImGui.GetWindowDrawList();
        var       controlY = start.Y         + ((height - InstallerTheme.ControlHeight) * 0.5f);
        var       right    = start.X + width - (4f                                      * scale);
        var       isFailed = operation.Stage == PluginOperationStage.Failed;

        if (isFailed)
        {
            if (Action("##log", "日志"))
                Service<DalamudInterface>.Get().OpenLogWindow();
            if (operation.CanRetry && Action("##retry", "重试"))
                operations.RetryOperation(operation.OperationId);
        }
        else if (operation.CanCancel && Action("##cancel", "取消"))
            operations.CancelOperation(operation.OperationId);

        var textWidth = right                     - start.X                   - (8f * scale);
        var line1Y    = start.Y + (height * 0.5f) - ImGui.GetTextLineHeight() - scale;
        var line2Y    = start.Y                   + (height * 0.5f)           + (2f * scale);
        var title     = InstallerText.Fit($"{PluginInstallerFormatting.FormatOperationKindLabel(operation.Kind)} {operation.DisplayName}".Trim(), textWidth);
        drawList.AddText
        (
            start with
            {
                Y = line1Y
            },
            InstallerTheme.U32(InstallerTheme.Text),
            title.Text ?? string.Empty
        );

        var message = isFailed ?
                          operation.ErrorMessage ?? "操作失败。" :
                          PluginInstallerFormatting.FormatOperationProgressText(operation.Stage, operation.Download);
        var detail = InstallerText.Fit(message, textWidth);
        drawList.AddText
        (
            start with
            {
                Y = line2Y
            },
            InstallerTheme.U32
            (
                isFailed ?
                    InstallerTheme.Error :
                    InstallerTheme.TextMuted
            ),
            detail.Text ?? string.Empty
        );

        if (GetDownloadFraction(operation) is { } fraction)
            InstallerWidgets.DrawProgressLine
            (
                drawList,
                start with
                {
                    Y = start.Y + height - (3f * scale)
                },
                new Vector2(width, 2f * scale),
                fraction
            );

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, height));
        if (detail.IsTruncated && ImGui.IsMouseHoveringRect(start, new Vector2(right, start.Y + height)))
            ImGui.SetTooltip(message);

        return;

        bool Action(string actionID, string label)
        {
            right -= InstallerWidgets.GetButtonWidth(label);
            ImGui.SetCursorScreenPos(new Vector2(right, controlY));
            return InstallerWidgets.Button(actionID, label, ButtonKind.Ghost);
        }
    }

    #region 常量

    /// <summary>
    ///     任务栏高度（未缩放）。
    /// </summary>
    public const float BASE_HEIGHT = 36f;

    private const string POPUP_ID = "##XlInstallerOpsPopup";

    /// <summary>
    ///     启用、禁用等短操作在此时长内完成时不显示任务栏，避免列表随任务栏出现而跳动。
    /// </summary>
    private static readonly TimeSpan QuickOperationGrace = TimeSpan.FromSeconds(1.5);

    #endregion
}
