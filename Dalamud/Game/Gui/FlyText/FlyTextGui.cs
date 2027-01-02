using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Dalamud.Game.Text.SeStringHandling;
using Dalamud.Hooking;
using Dalamud.IoC;
using Dalamud.IoC.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Services;
using Dalamud.Utility;
using FFXIVClientStructs.FFXIV.Client.UI;
using FFXIVClientStructs.FFXIV.Component.GUI;
using InteropGenerator.Runtime;

namespace Dalamud.Game.Gui.FlyText;

/// <summary>
/// This class facilitates interacting with and creating native in-game "fly text".
/// </summary>
[ServiceManager.EarlyLoadedService]
internal sealed class FlyTextGui : IInternalDisposableService, IFlyTextGui
{
    private static readonly ModuleLog Log = ModuleLog.Create<FlyTextGui>();

    /// <summary>
    /// The hook that fires when the game creates a fly text element.
    /// </summary>
    private readonly Hook<AddonFlyText.Delegates.CreateFlyText> createFlyTextHook;

    [ServiceManager.ServiceConstructor]
    private unsafe FlyTextGui()
    {
        this.createFlyTextHook = Hook<AddonFlyText.Delegates.CreateFlyText>.FromAddress
        (
            AddonFlyText.Addresses.CreateFlyText.Value,
            this.CreateFlyTextDetour
        );
        this.createFlyTextHook.Enable();
    }

    /// <inheritdoc/>
    public event IFlyTextGui.OnFlyTextCreatedDelegate? FlyTextCreated;

    /// <summary>
    /// Disposes of managed and unmanaged resources.
    /// </summary>
    void IInternalDisposableService.DisposeService() => this.createFlyTextHook.Dispose();

    /// <inheritdoc/>
    public unsafe void AddFlyText
        (FlyTextKind kind, uint actorIndex, uint val1, uint val2, SeString text1, SeString text2, uint color, uint icon, uint damageTypeIcon)
    {
        // Known valid flytext region within the atk arrays
        const uint NUM_OFFSET = 161u;
        const uint STR_OFFSET = 28u;

        var flytext = (AddonFlyText*)RaptureAtkUnitManager.Instance()->GetAddonByName("_FlyText"u8);
        if (flytext == null)
            return;

        // Get the number and string arrays we need
        var numArray = AtkStage.Instance()->GetNumberArrayData(NumberArrayType.FlyText);
        var strArray = AtkStage.Instance()->GetStringArrayData(StringArrayType.FlyText);

        // Write the values to the arrays using a known valid flytext region
        numArray->IntArray[NUM_OFFSET + 0] = 1; // Some kind of "Enabled" flag for this section
        numArray->IntArray[NUM_OFFSET + 1] = (int)kind;
        numArray->IntArray[NUM_OFFSET + 2] = unchecked((int)val1);
        numArray->IntArray[NUM_OFFSET + 3] = unchecked((int)val2);
        numArray->IntArray[NUM_OFFSET + 4] = unchecked((int)damageTypeIcon); // Icons for damage type
        numArray->IntArray[NUM_OFFSET + 5] = 5;                              // Unknown
        numArray->IntArray[NUM_OFFSET + 6] = unchecked((int)color);
        numArray->IntArray[NUM_OFFSET + 7] = unchecked((int)icon);
        numArray->IntArray[NUM_OFFSET + 8] = 0; // Unknown
        numArray->IntArray[NUM_OFFSET + 9] = 0; // Unknown, has something to do with yOffset

        strArray->SetValue((int)STR_OFFSET + 0, text1.EncodeWithNullTerminator(), false);
        strArray->SetValue((int)STR_OFFSET + 1, text2.EncodeWithNullTerminator(), false);

        flytext->AddFlyText(actorIndex, 1, numArray, NUM_OFFSET, 10, strArray, STR_OFFSET, 2, 0);
    }

    private unsafe nint CreateFlyTextDetour
    (
        AddonFlyText*  thisPtr,
        int            kind,
        int            val1,
        int            val2,
        CStringPointer text2,
        uint           color,
        uint           icon,
        uint           damageTypeIcon,
        CStringPointer text1,
        float          yOffset
    )
    {
        var retVal = nint.Zero;

        try
        {
            var handled = false;

            var tmpKind           = (FlyTextKind)kind;
            var tmpVal1           = val1;
            var tmpVal2           = val2;
            var tmpText1          = text1.AsDalamudSeString();
            var tmpText2          = text2.AsDalamudSeString();
            var tmpColor          = color;
            var tmpIcon           = icon;
            var tmpDamageTypeIcon = damageTypeIcon;
            var tmpYOffset        = yOffset;

            var originalText1 = tmpText1.EncodeWithNullTerminator();
            var originalText2 = tmpText2.EncodeWithNullTerminator();

            Log.Verbose
            (
                "CreateFlyTextDetour called with addonFlyText({AddonFlyText:X}) kind({Kind}) val1({Val1}) val2({Val2}) damageTypeIcon({DamageTypeIcon}) text1({Text1Ptr:X}, \"{Text1}\") text2({Text2Ptr:X}, \"{Text2}\") color({Color:X}) icon({Icon}) yOffset({YOffset})",
                (nint)thisPtr,
                kind,
                val1,
                val2,
                damageTypeIcon,
                (nint)text1.Value,
                tmpText1,
                (nint)text2.Value,
                tmpText2,
                color,
                icon,
                yOffset
            );

            foreach (var d in Delegate.EnumerateInvocationList(this.FlyTextCreated))
            {
                try
                {
                    d
                    (
                        ref tmpKind,
                        ref tmpVal1,
                        ref tmpVal2,
                        ref tmpText1,
                        ref tmpText2,
                        ref tmpColor,
                        ref tmpIcon,
                        ref tmpDamageTypeIcon,
                        ref tmpYOffset,
                        ref handled
                    );
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Exception during raise of {Handler}", d.Method.ToString());
                }
            }

            // If handled, ignore the original call
            if (handled)
            {
                // Returning null to AddFlyText from CreateFlyText will result
                // in the operation being dropped entirely.
                return IntPtr.Zero;
            }

            var maybeModifiedText1 = tmpText1.EncodeWithNullTerminator();
            var maybeModifiedText2 = tmpText2.EncodeWithNullTerminator();

            // Check if any values have changed
            var dirty = (int)tmpKind != kind                             ||
                        tmpVal1      != val1                             ||
                        tmpVal2      != val2                             ||
                        !maybeModifiedText1.SequenceEqual(originalText1) ||
                        !maybeModifiedText2.SequenceEqual(originalText2) ||
                        tmpDamageTypeIcon              != damageTypeIcon ||
                        tmpColor                       != color          ||
                        tmpIcon                        != icon           ||
                        Math.Abs(tmpYOffset - yOffset) > float.Epsilon;

            // If not dirty, make the original call
            if (!dirty)
            {
                return this.createFlyTextHook.Original
                (
                    thisPtr,
                    kind,
                    val1,
                    val2,
                    text2,
                    color,
                    icon,
                    damageTypeIcon,
                    text1,
                    yOffset
                );
            }

            var pText1 = Marshal.AllocHGlobal(maybeModifiedText1.Length);
            var pText2 = Marshal.AllocHGlobal(maybeModifiedText2.Length);
            Marshal.Copy(maybeModifiedText1, 0, pText1, maybeModifiedText1.Length);
            Marshal.Copy(maybeModifiedText2, 0, pText2, maybeModifiedText2.Length);

            retVal = this.createFlyTextHook.Original
            (
                thisPtr,
                (int)tmpKind,
                tmpVal1,
                tmpVal2,
                (byte*)pText2,
                tmpColor,
                tmpIcon,
                tmpDamageTypeIcon,
                (byte*)pText1,
                tmpYOffset
            );

            Task.Delay(2000).ContinueWith
            (_ =>
                {
                    try
                    {
                        Marshal.FreeHGlobal(pText1);
                        Marshal.FreeHGlobal(pText2);
                    }
                    catch (Exception e)
                    {
                        Log.Verbose(e, "Exception occurred freeing strings in task");
                    }
                }
            );
        }
        catch (Exception e)
        {
            Log.Error(e, "Exception occurred in CreateFlyTextDetour!");
        }

        return retVal;
    }
}

/// <summary>
/// Plugin scoped version of FlyTextGui.
/// </summary>
[PluginInterface]
[ServiceManager.ScopedService]
#pragma warning disable SA1015
[ResolveVia<IFlyTextGui>]
#pragma warning restore SA1015
internal class FlyTextGuiPluginScoped : IInternalDisposableService, IFlyTextGui
{
    [ServiceManager.ServiceDependency]
    private readonly FlyTextGui flyTextGuiService = Service<FlyTextGui>.Get();

    /// <summary>
    /// Initializes a new instance of the <see cref="FlyTextGuiPluginScoped"/> class.
    /// </summary>
    internal FlyTextGuiPluginScoped() => this.flyTextGuiService.FlyTextCreated += this.FlyTextCreatedForward;

    /// <inheritdoc/>
    public event IFlyTextGui.OnFlyTextCreatedDelegate? FlyTextCreated;

    /// <inheritdoc/>
    void IInternalDisposableService.DisposeService()
    {
        this.flyTextGuiService.FlyTextCreated -= this.FlyTextCreatedForward;

        this.FlyTextCreated = null;
    }

    /// <inheritdoc/>
    public void AddFlyText(FlyTextKind kind, uint actorIndex, uint val1, uint val2, SeString text1, SeString text2, uint color, uint icon, uint damageTypeIcon) =>
        this.flyTextGuiService.AddFlyText(kind, actorIndex, val1, val2, text1, text2, color, icon, damageTypeIcon);

    private void FlyTextCreatedForward
    (
        ref FlyTextKind kind,
        ref int         val1,
        ref int         val2,
        ref SeString    text1,
        ref SeString    text2,
        ref uint        color,
        ref uint        icon,
        ref uint        damageTypeIcon,
        ref float       yOffset,
        ref bool        handled
    )
        => this.FlyTextCreated?.Invoke(ref kind, ref val1, ref val2, ref text1, ref text2, ref color, ref icon, ref damageTypeIcon, ref yOffset, ref handled);
}
