using System.Numerics;
using Dalamud.Game.Tooltip.Entries;
using Dalamud.Game.Tooltip.Enums;
using Dalamud.Game.Tooltip.StyleOptions;
using Dalamud.Internal.AddonToolkit.Classes;
using Dalamud.Internal.AddonToolkit.Enums;
using Dalamud.Internal.AddonToolkit.Nodes;
using FFXIVClientStructs.FFXIV.Component.GUI;
using Lumina.Text.ReadOnly;
using ClientStructs = FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Game.Tooltip.Nodes;

internal sealed class CustomTooltipNode : ResNode
{
    private readonly NineGridNode   backgroundTextureNode;
    private readonly FlexLayoutNode contentsNode;
    private readonly TextNode       pluginSourceNode;

    public CustomTooltipNode()
    {
        this.backgroundTextureNode = CreateBackgroundNode();
        this.backgroundTextureNode.AttachNode(this);

        this.contentsNode = new FlexLayoutNode
        {
            Orientation  = LayoutOrientation.Vertical,
            Width        = TOOLTIP_INNER_MAX_WIDTH,
            Position     = new Vector2(16.0f, 9.0f),
            AutoSize     = LayoutAutoSize.Height,
            ClipContents = true
        };
        this.contentsNode.AttachNode(this);

        this.pluginSourceNode = new TextNode
        {
            Size          = new Vector2(TOOLTIP_INNER_MAX_WIDTH, 20.0f),
            Position      = new Vector2(16.0f,                   9.0f),
            AlignmentType = ClientStructs.AlignmentType.Right,
            FontSize      = 10,
            String        = "SourcePluginNotSet",
            TextColor     = TooltipThemeColor.GetColor(3, Vector4.One)
        };
        this.pluginSourceNode.AttachNode(this);
    }

    public ReadOnlySeString SourcePluginName
    {
        get => this.pluginSourceNode.String;
        set => this.pluginSourceNode.String = value;
    }

    public void AddEntry(TooltipEntry entry)
    {
        switch (entry)
        {
            case StringTooltipEntry { String: var text, Options: { } textOptions }:
            {
                var newTextNode = new TextNode
                {
                    Width            = TOOLTIP_INNER_MAX_WIDTH,
                    String           = text,
                    TextColor        = textOptions.TextColor,
                    TextOutlineColor = textOptions.TextOutlineColor,
                    AlignmentType    = (ClientStructs.AlignmentType)textOptions.TextAlignment,
                    FontType         = (ClientStructs.FontType)textOptions.FontType,
                    TextFlags        = (ClientStructs.TextFlags)textOptions.TextFlags,
                    FontSize         = textOptions.TextSize,
                    LineSpacing      = textOptions.LineSpacing,
                    CharSpacing      = textOptions.CharacterSpacing
                };

                newTextNode.Height = newTextNode.GetTextDrawSize().Y;
                this.contentsNode.AddNode(newTextNode);
                break;
            }

            case ImageTooltipEntry { ImagePath: var path, Options: { } imageOptions, Size: var size }:
            {
                var newImageNode = new ImageNode
                {
                    Size        = size,
                    FitTexture  = true,
                    Color       = imageOptions.Color,
                    TexturePath = path
                };

                this.contentsNode.AddNode(newImageNode, CreateImageLayoutOptions(imageOptions.Alignment));
                break;
            }

            case IconTooltipEntry { IconId: var iconId, Options: { } iconOptions, Size: var size }:
            {
                var newIconNode = new ImageNode
                {
                    IconID     = iconId,
                    FitTexture = true,
                    Size       = size,
                    Color      = iconOptions.Color
                };

                this.contentsNode.AddNode(newIconNode, CreateImageLayoutOptions(iconOptions.Alignment));
                break;
            }

            case TextureTooltipEntry { Texture: var texture, Options: { } textureOptions, Size: var size }:
            {
                var newTextureNode = new ImageNode
                {
                    Size       = size,
                    FitTexture = true,
                    Color      = textureOptions.Color
                };

                newTextureNode.LoadTexture(texture);
                this.contentsNode.AddNode(newTextureNode, CreateImageLayoutOptions(textureOptions.Alignment));
                break;
            }
        }

        this.Size = new Vector2(TOOLTIP_INNER_MAX_WIDTH + 34.0f, this.contentsNode.Height + 18.0f);
    }

    protected override void OnSizeChanged()
    {
        base.OnSizeChanged();
        this.backgroundTextureNode.Size = this.Size;
    }

    private static NineGridNode CreateBackgroundNode()
    {
        var node = new NineGridNode
        {
            PartsRenderType = 3,
            NodeFlags = NodeFlags.AnchorTop  |
                        NodeFlags.AnchorLeft |
                        NodeFlags.Visible    |
                        NodeFlags.Enabled    |
                        NodeFlags.Fill       |
                        NodeFlags.EmitsEvents
        };

        node.PartsList.Add
        (
            new Part
            {
                TextureCoordinates = new Vector2(0.0f,  0.0f),
                Size               = new Vector2(16.0f, 64.0f),
                ID                 = 0,
                TexturePath        = $"{BACKGROUND_BASE_PATH}_Corner.tex"
            },
            new Part
            {
                TextureCoordinates = new Vector2(0.0f,  0.0f),
                Size               = new Vector2(32.0f, 64.0f),
                ID                 = 1,
                TexturePath        = $"{BACKGROUND_BASE_PATH}_H.tex"
            },
            new Part
            {
                TextureCoordinates = new Vector2(16.0f, 0.0f),
                Size               = new Vector2(16.0f, 64.0f),
                ID                 = 2,
                TexturePath        = $"{BACKGROUND_BASE_PATH}_Corner.tex"
            },
            new Part
            {
                TextureCoordinates = new Vector2(0.0f,  0.0f),
                Size               = new Vector2(16.0f, 32.0f),
                ID                 = 3,
                TexturePath        = $"{BACKGROUND_BASE_PATH}_V.tex"
            },
            new Part
            {
                TextureCoordinates = new Vector2(0.0f,  0.0f),
                Size               = new Vector2(32.0f, 32.0f),
                ID                 = 4,
                TexturePath        = $"{BACKGROUND_BASE_PATH}_HV.tex"
            },
            new Part
            {
                TextureCoordinates = new Vector2(16.0f, 0.0f),
                Size               = new Vector2(16.0f, 32.0f),
                ID                 = 5,
                TexturePath        = $"{BACKGROUND_BASE_PATH}_V.tex"
            },
            new Part
            {
                TextureCoordinates = new Vector2(0.0f,  64.0f),
                Size               = new Vector2(16.0f, 32.0f),
                ID                 = 6,
                TexturePath        = $"{BACKGROUND_BASE_PATH}_Corner.tex"
            },
            new Part
            {
                TextureCoordinates = new Vector2(0.0f,  64.0f),
                Size               = new Vector2(32.0f, 32.0f),
                ID                 = 7,
                TexturePath        = $"{BACKGROUND_BASE_PATH}_H.tex"
            },
            new Part
            {
                TextureCoordinates = new Vector2(16.0f, 64.0f),
                Size               = new Vector2(16.0f, 32.0f),
                ID                 = 8,
                TexturePath        = $"{BACKGROUND_BASE_PATH}_Corner.tex"
            }
        );

        return node;
    }

    private static LayoutItemOptions CreateImageLayoutOptions(ImageAlignment alignment) => alignment switch
    {
        ImageAlignment.Right => new LayoutItemOptions
        {
            HorizontalAlign = LayoutAlignment.End
        },
        ImageAlignment.Centered => new LayoutItemOptions
        {
            HorizontalAlign = LayoutAlignment.Center
        },
        _ => new LayoutItemOptions
        {
            HorizontalAlign = LayoutAlignment.Start
        }
    };

    #region 常量

    private const float  TOOLTIP_INNER_MAX_WIDTH = 342.0f;
    private const string BACKGROUND_BASE_PATH    = "ui/uld/WindowF_BgNormal";

    #endregion
}
