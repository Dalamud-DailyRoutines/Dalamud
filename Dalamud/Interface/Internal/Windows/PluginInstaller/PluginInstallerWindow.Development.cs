using System.Numerics;
using System.Threading.Tasks;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Textures.Internal;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.Utility;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller;

/// <summary>
/// 插件安装器。
/// </summary>
internal partial class PluginInstallerWindow
{
    private readonly string[] testerImagePaths = [string.Empty, string.Empty, string.Empty, string.Empty, string.Empty];

    private string testerIconPath = string.Empty;

    private Task<IDalamudTextureWrap>?[]? testerImages;

    private Task<IDalamudTextureWrap>? testerIcon;

    private bool testerError;

    private bool testerUpdateAvailable;

    private void DisposeImageTester()
    {
        _               = this.testerIcon?.ToContentDisposedTask();
        this.testerIcon = null;

        if (this.testerImages != null)
        {
            foreach (var image in this.testerImages)
                _ = image?.ToContentDisposedTask();
            this.testerImages = null;
        }
    }

    private void DrawImageTester()
    {
        var sectionSize = ImGuiHelpers.GlobalScale * 66;
        var startCursor = ImGui.GetCursorPos();

        ImGui.PushStyleColor(ImGuiCol.Button, new Vector4(0.5f, 0.5f, 0.5f, 0.1f));

        ImGui.PushStyleColor(ImGuiCol.ButtonHovered, new Vector4(0.5f, 0.5f, 0.5f, 0.2f));
        ImGui.PushStyleColor(ImGuiCol.ButtonActive,  new Vector4(0.5f, 0.5f, 0.5f, 0.35f));
        ImGui.PushStyleVar(ImGuiStyleVar.FrameRounding, 0);

        ImGui.Button($"###pluginTesterCollapsibleBtn", new Vector2(ImGui.GetWindowWidth() - (ImGuiHelpers.GlobalScale * 35), sectionSize));

        ImGui.PopStyleVar();

        ImGui.PopStyleColor(3);

        ImGui.SetCursorPos(startCursor);

        var hasIcon = this.testerIcon?.IsCompletedSuccessfully is true;

        var iconTex          = this.imageCache.DefaultIcon;
        if (hasIcon) iconTex = this.testerIcon.Result;

        var iconSize = ImGuiHelpers.ScaledVector2(64, 64);

        var cursorBeforeImage = ImGui.GetCursorPos();
        ImGui.Image(iconTex.Handle, iconSize);
        ImGui.SameLine();

        if (this.testerError)
        {
            ImGui.SetCursorPos(cursorBeforeImage);
            ImGui.Image(this.imageCache.TroubleIcon.Handle, iconSize);
            ImGui.SameLine();
        }
        else if (this.testerUpdateAvailable)
        {
            ImGui.SetCursorPos(cursorBeforeImage);
            ImGui.Image(this.imageCache.UpdateIcon.Handle, iconSize);
            ImGui.SameLine();
        }

        ImGuiHelpers.ScaledDummy(5);
        ImGui.SameLine();

        var cursor = ImGui.GetCursorPos();
        // Name
        ImGui.Text("示例插件"u8);

        // Download count
        var downloadCountText = $"作者：示例作者（{69420:N0}次下载）";

        ImGui.SameLine();
        ImGui.TextColored(ImGuiColors.DalamudGrey3, downloadCountText);

        cursor.Y += ImGui.GetTextLineHeightWithSpacing();
        ImGui.SetCursorPos(cursor);

        // Description
        ImGui.TextWrapped("这里显示插件简介。"u8);

        startCursor.Y += sectionSize;
        ImGui.SetCursorPos(startCursor);

        ImGuiHelpers.ScaledDummy(5);

        ImGui.Indent();

        // Description
        ImGui.TextWrapped("这里显示插件说明。\n支持多行文字。\n用于预览插件信息的显示效果。"u8);

        ImGuiHelpers.ScaledDummy(5);

        // Controls
        const string VERSION_STRING = "1.0.0.0";
        const string BUTTON_TEXT    = $"安装 v{VERSION_STRING}";
        ImGui.Button($"{BUTTON_TEXT}##{BUTTON_TEXT}testing");

        ImGui.SameLine();
        InstallerWidgets.Button("##tester_home", "插件主页", icon: FontAwesomeIcon.Globe);

        if (this.testerImages != null)
        {
            ImGuiHelpers.ScaledDummy(5);

            const float THUMB_FACTOR = 2.7f;

            const int SCROLL_BAR_SIZE = 15;
            ImGui.PushStyleVar(ImGuiStyleVar.ScrollbarSize, SCROLL_BAR_SIZE);
            ImGui.PushStyleColor(ImGuiCol.ScrollbarBg, Vector4.Zero);

            var width = ImGui.GetWindowWidth();

            if (ImGui.BeginChild
                (
                    "pluginTestingImageScrolling"u8,
                    new Vector2(width - (70 * ImGuiHelpers.GlobalScale), (PluginImageCache.PluginImageHeight / THUMB_FACTOR) + SCROLL_BAR_SIZE),
                    false,
                    ImGuiWindowFlags.HorizontalScrollbar |
                    ImGuiWindowFlags.NoScrollWithMouse   |
                    ImGuiWindowFlags.NoBackground
                ))
            {
                if (this.testerImages is { Length: > 0 })
                {
                    for (var i = 0; i < this.testerImages.Length; i++)
                    {
                        var popupId   = $"pluginTestingImage{i}";
                        var imageTask = this.testerImages[i];
                        if (imageTask == null)
                            continue;

                        if (!imageTask.IsCompleted)
                        {
                            ImGui.Text("正在加载……"u8);
                            continue;
                        }

                        if (imageTask.Exception is not null)
                        {
                            ImGui.Text(imageTask.Exception.ToString());
                            continue;
                        }

                        var image = imageTask.Result;

                        ImGui.PushStyleVar(ImGuiStyleVar.PopupBorderSize, 0);
                        ImGui.PushStyleVar(ImGuiStyleVar.WindowPadding,   Vector2.Zero);
                        ImGui.PushStyleVar(ImGuiStyleVar.FramePadding,    Vector2.Zero);

                        if (ImGui.BeginPopup(popupId))
                        {
                            if (ImGui.ImageButton(image.Handle, new Vector2(image.Width, image.Height)))
                                ImGui.CloseCurrentPopup();

                            ImGui.EndPopup();
                        }

                        ImGui.PopStyleVar(3);

                        ImGui.PushStyleVar(ImGuiStyleVar.FramePadding, Vector2.Zero);

                        float       xAct  = image.Width;
                        float       yAct  = image.Height;
                        const float X_MAX = PluginImageCache.PluginImageWidth;
                        const float Y_MAX = PluginImageCache.PluginImageHeight;

                        // scale image if undersized
                        if (xAct < X_MAX && yAct < Y_MAX)
                        {
                            var scale = Math.Min(X_MAX / xAct, Y_MAX / yAct);
                            xAct *= scale;
                            yAct *= scale;
                        }

                        var size = ImGuiHelpers.ScaledVector2(xAct / THUMB_FACTOR, yAct / THUMB_FACTOR);
                        if (ImGui.ImageButton(image.Handle, size))
                            ImGui.OpenPopup(popupId);

                        ImGui.PopStyleVar();

                        if (i < this.testerImages.Length - 1)
                        {
                            ImGui.SameLine();
                            ImGuiHelpers.ScaledDummy(5);
                            ImGui.SameLine();
                        }
                    }
                }
            }

            ImGui.EndChild();

            ImGui.PopStyleVar();
            ImGui.PopStyleColor();

            ImGui.Unindent();
        }

        ImGuiHelpers.ScaledDummy(20);

        ImGui.InputText("图标路径"u8, ref this.testerIconPath, 1000);
        if (this.testerIcon != null)
            CheckImageSize(this.testerIcon, PluginImageCache.PluginIconWidth, PluginImageCache.PluginIconHeight, true);
        ImGui.InputText("图片1路径"u8, ref this.testerImagePaths[0], 1000);
        if (this.testerImages?.Length > 0)
            CheckImageSize(this.testerImages[0], PluginImageCache.PluginImageWidth, PluginImageCache.PluginImageHeight, false);
        ImGui.InputText("图片2路径"u8, ref this.testerImagePaths[1], 1000);
        if (this.testerImages?.Length > 1)
            CheckImageSize(this.testerImages[1], PluginImageCache.PluginImageWidth, PluginImageCache.PluginImageHeight, false);
        ImGui.InputText("图片3路径"u8, ref this.testerImagePaths[2], 1000);
        if (this.testerImages?.Length > 2)
            CheckImageSize(this.testerImages[2], PluginImageCache.PluginImageWidth, PluginImageCache.PluginImageHeight, false);
        ImGui.InputText("图片4路径"u8, ref this.testerImagePaths[3], 1000);
        if (this.testerImages?.Length > 3)
            CheckImageSize(this.testerImages[3], PluginImageCache.PluginImageWidth, PluginImageCache.PluginImageHeight, false);
        ImGui.InputText("图片5路径"u8, ref this.testerImagePaths[4], 1000);
        if (this.testerImages?.Length > 4)
            CheckImageSize(this.testerImages[4], PluginImageCache.PluginImageWidth, PluginImageCache.PluginImageHeight, false);

        var tm = Service<TextureManager>.Get();

        if (ImGui.Button("加载"u8))
        {
            try
            {
                _               = this.testerIcon?.ToContentDisposedTask();
                this.testerIcon = null;

                if (this.testerImages != null)
                {
                    foreach (var image in this.testerImages)
                        _ = image?.ToContentDisposedTask();
                }

                if (!this.testerIconPath.IsNullOrEmpty())
                {
                    this.testerIcon = tm.Shared.GetFromFile(this.testerIconPath).RentAsync();
                }

                this.testerImages = new Task<IDalamudTextureWrap>?[this.testerImagePaths.Length];

                for (var i = 0; i < this.testerImagePaths.Length; i++)
                {
                    if (this.testerImagePaths[i].IsNullOrEmpty())
                        continue;

                    this.testerImages[i] = tm.Shared.GetFromFile(this.testerImagePaths[i]).RentAsync();
                }
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Could not load plugin images for testing");
            }
        }

        ImGui.Checkbox("显示错误标记"u8, ref this.testerError);
        ImGui.Checkbox("显示更新标记"u8, ref this.testerUpdateAvailable);

        return;

        static void CheckImageSize
        (
            Task<IDalamudTextureWrap>? imageTask,
            int                        maxWidth,
            int                        maxHeight,
            bool                       requireSquare
        )
        {
            if (imageTask == null)
                return;

            if (!imageTask.IsCompleted)
            {
                ImGui.Text("正在加载……"u8);
                return;
            }

            ImGui.PushStyleColor(ImGuiCol.Text, ImGuiColors.ErrorForeground);

            if (imageTask.Exception is { } exc)
            {
                ImGui.Text(exc.ToString());
            }
            else if (imageTask.IsCompletedSuccessfully)
            {
                var image = imageTask.Result;

                if (image.Width > maxWidth || image.Height > maxHeight)
                {
                    ImGui.Text
                    (
                        $"图片分辨率超出限制（{image.Width} × {image.Height}，最大为 {maxWidth} × {maxHeight}）。"
                    );
                }

                if (requireSquare && image.Width != image.Height)
                    ImGui.Text($"图标必须为正方形，当前尺寸为 {image.Width} × {image.Height}。");
            }

            ImGui.PopStyleColor();
        }

    }
}
