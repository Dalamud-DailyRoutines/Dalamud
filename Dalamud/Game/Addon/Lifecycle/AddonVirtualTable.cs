using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using Dalamud.Game.Addon.Events;
using Dalamud.Game.Addon.Lifecycle.AddonArgTypes;
using Dalamud.Logging.Internal;
using FFXIVClientStructs.FFXIV.Client.System.Memory;
using FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Game.Addon.Lifecycle;

/// <summary>
///     Represents a class that holds references to an addons original and modified virtual table entries.
/// </summary>
/// REGION TODO: 国服特供一大堆性能与安全性优化。
internal unsafe class AddonVirtualTable : IDisposable
{
    private const int VIRTUAL_TABLE_ENTRY_COUNT = 200;

    private const bool ENABLE_LOGGING = false;

    private static readonly ModuleLog Log = new("LifecycleVT");

    private readonly AddonLifecycle lifecycleService;

    private readonly AddonSetupArgs           setupArgs;
    private readonly AddonArgs                finalizeArgs;
    private readonly AddonArgs                drawArgs;
    private readonly AddonArgs                updateArgs;
    private readonly AddonRefreshArgs         refreshArgs;
    private readonly AddonRequestedUpdateArgs requestedUpdateArgs;
    private readonly AddonReceiveEventArgs    receiveEventArgs;
    private readonly AddonArgs                openArgs;
    private readonly AddonCloseArgs           closeArgs;
    private readonly AddonShowArgs            showArgs;
    private readonly AddonHideArgs            hideArgs;
    private readonly AddonArgs                onMoveArgs;
    private readonly AddonArgs                onMouseOverArgs;
    private readonly AddonArgs                onMouseOutArgs;
    private readonly AddonArgs                focusArgs;
    private readonly AddonFocusChangedArgs    focusChangedArgs;

    private uint activeSlotsMask;
    private int  disposed;

    /// <summary>
    ///     Initializes a new instance of the <see cref="AddonVirtualTable" /> class.
    /// </summary>
    /// <param name="addon">AtkUnitBase* for the addon to replace the table of.</param>
    /// <param name="lifecycleService">Reference to AddonLifecycle service to callback and invoke listeners.</param>
    internal AddonVirtualTable(AtkUnitBase* addon, AddonLifecycle lifecycleService)
    {
        AtkUnitBase           = addon;
        this.lifecycleService = lifecycleService;
        AddonName             = addon->NameString;

        setupArgs = new AddonSetupArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        finalizeArgs = new AddonArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        drawArgs = new AddonArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        updateArgs = new AddonArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        refreshArgs = new AddonRefreshArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        requestedUpdateArgs = new AddonRequestedUpdateArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        receiveEventArgs = new AddonReceiveEventArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        openArgs = new AddonArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        closeArgs = new AddonCloseArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        showArgs = new AddonShowArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        hideArgs = new AddonHideArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        onMoveArgs = new AddonArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        onMouseOverArgs = new AddonArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        onMouseOutArgs = new AddonArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        focusArgs = new AddonArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };
        focusChangedArgs = new AddonFocusChangedArgs
        {
            Addon     = addon,
            AddonName = AddonName
        };

        OriginalVirtualTable = addon->VirtualTable;

        var tableSize = (ulong)(sizeof(nint) * VIRTUAL_TABLE_ENTRY_COUNT);
        ModifiedVirtualTable = (AtkUnitBase.AtkUnitBaseVirtualTable*)IMemorySpace.GetUISpace()->Malloc(tableSize, 8);
        NativeMemory.Copy(OriginalVirtualTable, ModifiedVirtualTable, (nuint)tableSize);

        ModifiedVirtualTable->Dtor = &OnAddonDestructor;

        SyncAllSlots();

        Interlocked.Exchange(ref *(nint*)&addon->VirtualTable, (nint)ModifiedVirtualTable);
    }

    internal enum Slot
    {
        OnSetup,
        Finalizer,
        Draw,
        Update,
        OnRefresh,
        OnRequestedUpdate,
        ReceiveEvent,
        Open,
        Close,
        Show,
        Hide,
        OnMove,
        OnMouseOver,
        OnMouseOut,
        Focus,
        OnFocusChange
    }

    /// <summary>
    ///     Gets the addon pointer associated with this virtual table.
    /// </summary>
    internal AtkUnitBase* AtkUnitBase { get; }

    /// <summary>
    ///     Gets the cached name of the addon.
    /// </summary>
    internal string AddonName { get; }

    /// <summary>
    ///     Gets the original virtual table address for this addon.
    /// </summary>
    internal AtkUnitBase.AtkUnitBaseVirtualTable* OriginalVirtualTable { get; }

    /// <summary>
    ///     Gets the modified virtual address for this addon.
    /// </summary>
    internal AtkUnitBase.AtkUnitBaseVirtualTable* ModifiedVirtualTable { get; private set; }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;

        if (AtkUnitBase is not null)
            Interlocked.Exchange(ref *(nint*)&AtkUnitBase->VirtualTable, (nint)OriginalVirtualTable);

        FreeModifiedTable();
    }

    internal void SyncAllSlots()
    {
        UpdateSlot(Slot.OnSetup,           lifecycleService.HasListenersForSlot(Slot.OnSetup,           AddonName));
        UpdateSlot(Slot.Finalizer,         lifecycleService.HasListenersForSlot(Slot.Finalizer,         AddonName));
        UpdateSlot(Slot.Draw,              lifecycleService.HasListenersForSlot(Slot.Draw,              AddonName));
        UpdateSlot(Slot.Update,            lifecycleService.HasListenersForSlot(Slot.Update,            AddonName));
        UpdateSlot(Slot.OnRefresh,         lifecycleService.HasListenersForSlot(Slot.OnRefresh,         AddonName));
        UpdateSlot(Slot.OnRequestedUpdate, lifecycleService.HasListenersForSlot(Slot.OnRequestedUpdate, AddonName));
        UpdateSlot(Slot.ReceiveEvent,      lifecycleService.HasListenersForSlot(Slot.ReceiveEvent,      AddonName));
        UpdateSlot(Slot.Open,              lifecycleService.HasListenersForSlot(Slot.Open,              AddonName));
        UpdateSlot(Slot.Close,             lifecycleService.HasListenersForSlot(Slot.Close,             AddonName));
        UpdateSlot(Slot.Show,              lifecycleService.HasListenersForSlot(Slot.Show,              AddonName));
        UpdateSlot(Slot.Hide,              lifecycleService.HasListenersForSlot(Slot.Hide,              AddonName));
        UpdateSlot(Slot.OnMove,            lifecycleService.HasListenersForSlot(Slot.OnMove,            AddonName));
        UpdateSlot(Slot.OnMouseOver,       lifecycleService.HasListenersForSlot(Slot.OnMouseOver,       AddonName));
        UpdateSlot(Slot.OnMouseOut,        lifecycleService.HasListenersForSlot(Slot.OnMouseOut,        AddonName));
        UpdateSlot(Slot.Focus,             lifecycleService.HasListenersForSlot(Slot.Focus,             AddonName));
        UpdateSlot(Slot.OnFocusChange,     lifecycleService.HasListenersForSlot(Slot.OnFocusChange,     AddonName));
    }

    internal void UpdateSlot(Slot slot, bool shouldHook)
    {
        if (disposed != 0 || ModifiedVirtualTable is null)
            return;

        var (modSlotAddress, origFn, detourFn) = GetSlotPointers(slot);
        var modSlotPtr = (nint*)modSlotAddress;
        var current    = Volatile.Read(ref *modSlotPtr);

        if (current != origFn && current != detourFn)
            return;

        var target = shouldHook ?
                         detourFn :
                         origFn;

        if (current != target)
            Interlocked.Exchange(ref *modSlotPtr, target);
    }

    [UnmanagedCallersOnly]
    private static AtkEventListener* OnAddonDestructor(AtkUnitBase* thisPtr, byte freeFlags)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return null;

        AtkEventListener* result = null;

        try
        {
            table.LogEvent(ENABLE_LOGGING);
            AddonLifecycle.UnregisterTable(table);

            try
            {
                result = table.OriginalVirtualTable->Dtor(thisPtr, freeFlags);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon Dtor. This may be a bug in the game or another plugin hooking this method");
            }
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonDestructor");
        }
        finally
        {
            if (Interlocked.Exchange(ref table.disposed, 1) == 0)
                table.FreeModifiedTable();
        }

        return result;
    }

    [UnmanagedCallersOnly]
    private static void OnAddonSetup(AtkUnitBase* addon, uint valueCount, AtkValue* values)
    {
        if (!AddonLifecycle.TryGetTable(addon, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.OnSetup;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonSetupArgs
                       {
                           Addon     = addon,
                           AddonName = table.AddonName
                       } :
                       table.setupArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.AtkValueCount            = valueCount;
            args.AtkValues                = (nint)values;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreSetup, args);

            valueCount = args.AtkValueCount;
            values     = (AtkValue*)args.AtkValues;

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->OnSetup(addon, valueCount, values);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon OnSetup. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostSetup, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonSetup");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonFinalize(AtkUnitBase* thisPtr)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.Finalizer;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.finalizeArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreFinalize, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->Finalizer(thisPtr);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon Finalizer. This may be a bug in the game or another plugin hooking this method");
            }
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonFinalize");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonDraw(AtkUnitBase* addon)
    {
        if (!AddonLifecycle.TryGetTable(addon, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.Draw;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonArgs
                       {
                           Addon     = addon,
                           AddonName = table.AddonName
                       } :
                       table.drawArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreDraw, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->Draw(addon);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon Draw. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostDraw, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonDraw");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonUpdate(AtkUnitBase* addon, float delta)
    {
        if (!AddonLifecycle.TryGetTable(addon, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.Update;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonArgs
                       {
                           Addon     = addon,
                           AddonName = table.AddonName
                       } :
                       table.updateArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreUpdate, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->Update(addon, delta);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon Update. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostUpdate, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonUpdate");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static byte OnAddonRefresh(AtkUnitBase* addon, uint valueCount, AtkValue* values)
    {
        if (!AddonLifecycle.TryGetTable(addon, out var table))
            return 0;

        const uint SLOT_BIT    = 1u << (int)Slot.OnRefresh;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonRefreshArgs
                       {
                           Addon     = addon,
                           AddonName = table.AddonName
                       } :
                       table.refreshArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        var result = false;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.AtkValueCount            = valueCount;
            args.AtkValues                = (nint)values;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreRefresh, args);

            valueCount = args.AtkValueCount;
            values     = (AtkValue*)args.AtkValues;

            try
            {
                if (!args.PreventOriginalRequested)
                    result = table.OriginalVirtualTable->OnRefresh(addon, valueCount, values);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon OnRefresh. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostRefresh, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonRefresh");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }

        return result ?
                   (byte)1 :
                   (byte)0;
    }

    [UnmanagedCallersOnly]
    private static void OnRequestedUpdate(AtkUnitBase* addon, NumberArrayData** numberArrayData, StringArrayData** stringArrayData)
    {
        if (!AddonLifecycle.TryGetTable(addon, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.OnRequestedUpdate;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonRequestedUpdateArgs
                       {
                           Addon     = addon,
                           AddonName = table.AddonName
                       } :
                       table.requestedUpdateArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.NumberArrayData          = (nint)numberArrayData;
            args.StringArrayData          = (nint)stringArrayData;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreRequestedUpdate, args);

            numberArrayData = (NumberArrayData**)args.NumberArrayData;
            stringArrayData = (StringArrayData**)args.StringArrayData;

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->OnRequestedUpdate(addon, numberArrayData, stringArrayData);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon OnRequestedUpdate. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostRequestedUpdate, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnRequestedUpdate");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonReceiveEvent(AtkUnitBase* addon, AtkEventType eventType, int eventParam, AtkEvent* atkEvent, AtkEventData* atkEventData)
    {
        if (!AddonLifecycle.TryGetTable(addon, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.ReceiveEvent;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonReceiveEventArgs
                       {
                           Addon     = addon,
                           AddonName = table.AddonName
                       } :
                       table.receiveEventArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.AtkEventType             = (AddonEventType)eventType;
            args.EventParam               = eventParam;
            args.AtkEvent                 = (nint)atkEvent;
            args.AtkEventData             = (nint)atkEventData;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreReceiveEvent, args);

            eventType    = (AtkEventType)args.AtkEventType;
            eventParam   = args.EventParam;
            atkEvent     = (AtkEvent*)args.AtkEvent;
            atkEventData = (AtkEventData*)args.AtkEventData;

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->ReceiveEvent(addon, eventType, eventParam, atkEvent, atkEventData);
                else if (atkEvent is not null)
                    atkEvent->SetEventIsHandled();
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon ReceiveEvent. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostReceiveEvent, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonReceiveEvent");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static byte OnAddonOpen(AtkUnitBase* thisPtr, uint depthLayer)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return 0;

        const uint SLOT_BIT    = 1u << (int)Slot.Open;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.openArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        var result = false;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreOpen, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    result = table.OriginalVirtualTable->Open(thisPtr, depthLayer);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon Open. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostOpen, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonOpen");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }

        return result ?
                   (byte)1 :
                   (byte)0;
    }

    [UnmanagedCallersOnly]
    private static byte OnAddonClose(AtkUnitBase* thisPtr, byte fireCallback)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return 0;

        const uint SLOT_BIT    = 1u << (int)Slot.Close;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonCloseArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.closeArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        var result = false;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.FireCallback             = fireCallback != 0;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreClose, args);

            var shouldFireCallback = args.FireCallback;

            try
            {
                if (!args.PreventOriginalRequested)
                    result = table.OriginalVirtualTable->Close(thisPtr, shouldFireCallback);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon Close. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostClose, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonClose");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }

        return result ?
                   (byte)1 :
                   (byte)0;
    }

    [UnmanagedCallersOnly]
    private static void OnAddonShow(AtkUnitBase* thisPtr, byte silenceOpenSoundEffect, uint unsetShowHideFlags)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.Show;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonShowArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.showArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.SilenceOpenSoundEffect   = silenceOpenSoundEffect != 0;
            args.UnsetShowHideFlags       = unsetShowHideFlags;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreShow, args);

            var shouldSilence = args.SilenceOpenSoundEffect;
            unsetShowHideFlags = args.UnsetShowHideFlags;

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->Show(thisPtr, shouldSilence, unsetShowHideFlags);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon Show. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostShow, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonShow");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonHide(AtkUnitBase* thisPtr, byte unkBool, byte callHideCallback, uint setShowHideFlags)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.Hide;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonHideArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.hideArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.UnknownBool              = unkBool          != 0;
            args.CallHideCallback         = callHideCallback != 0;
            args.SetShowHideFlags         = setShowHideFlags;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreHide, args);

            var shouldUnkBool          = args.UnknownBool;
            var shouldCallHideCallback = args.CallHideCallback;
            setShowHideFlags = args.SetShowHideFlags;

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->Hide(thisPtr, shouldUnkBool, shouldCallHideCallback, setShowHideFlags);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon Hide. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostHide, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonHide");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonMove(AtkUnitBase* thisPtr)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.OnMove;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.onMoveArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreMove, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->OnMove(thisPtr);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon OnMove. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostMove, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonMove");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonMouseOver(AtkUnitBase* thisPtr)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.OnMouseOver;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.onMouseOverArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreMouseOver, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->OnMouseOver(thisPtr);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon OnMouseOver. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostMouseOver, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonMouseOver");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonMouseOut(AtkUnitBase* thisPtr)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.OnMouseOut;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.onMouseOutArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreMouseOut, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->OnMouseOut(thisPtr);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon OnMouseOut. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostMouseOut, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonMouseOut");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonFocus(AtkUnitBase* thisPtr)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.Focus;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.focusArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreFocus, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->Focus(thisPtr);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon Focus. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostFocus, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonFocus");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAddonFocusChange(AtkUnitBase* thisPtr, byte isFocused)
    {
        if (!AddonLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.OnFocusChange;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AddonFocusChangedArgs
                       {
                           Addon     = thisPtr,
                           AddonName = table.AddonName
                       } :
                       table.focusChangedArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.ShouldFocus              = isFocused != 0;

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PreFocusChanged, args);

            var shouldFocus = args.ShouldFocus;

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->OnFocusChange(thisPtr, shouldFocus);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Addon OnFocusChanged. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AddonEvent.PostFocusChanged, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAddonFocusChange");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    private readonly record struct SlotPointers
    (
        nint ModSlotAddress,
        nint OriginalFunction,
        nint DetourFunction
    );

    private SlotPointers GetSlotPointers(Slot slot)
    {
        var mod = ModifiedVirtualTable;

        return slot switch
        {
            Slot.OnSetup => new SlotPointers
            (
                (nint)(&mod->OnSetup),
                (nint)OriginalVirtualTable->OnSetup,
                (nint)(delegate* unmanaged<AtkUnitBase*, uint, AtkValue*, void>)&OnAddonSetup
            ),
            Slot.Finalizer => new SlotPointers
            (
                (nint)(&mod->Finalizer),
                (nint)OriginalVirtualTable->Finalizer,
                (nint)(delegate* unmanaged<AtkUnitBase*, void>)&OnAddonFinalize
            ),
            Slot.Draw => new SlotPointers
            (
                (nint)(&mod->Draw),
                (nint)OriginalVirtualTable->Draw,
                (nint)(delegate* unmanaged<AtkUnitBase*, void>)&OnAddonDraw
            ),
            Slot.Update => new SlotPointers
            (
                (nint)(&mod->Update),
                (nint)OriginalVirtualTable->Update,
                (nint)(delegate* unmanaged<AtkUnitBase*, float, void>)&OnAddonUpdate
            ),
            Slot.OnRefresh => new SlotPointers
            (
                (nint)(&mod->OnRefresh),
                (nint)OriginalVirtualTable->OnRefresh,
                (nint)(delegate* unmanaged<AtkUnitBase*, uint, AtkValue*, byte>)&OnAddonRefresh
            ),
            Slot.OnRequestedUpdate => new SlotPointers
            (
                (nint)(&mod->OnRequestedUpdate),
                (nint)OriginalVirtualTable->OnRequestedUpdate,
                (nint)(delegate* unmanaged<AtkUnitBase*, NumberArrayData**, StringArrayData**, void>)&OnRequestedUpdate
            ),
            Slot.ReceiveEvent => new SlotPointers
            (
                (nint)(&mod->ReceiveEvent),
                (nint)OriginalVirtualTable->ReceiveEvent,
                (nint)(delegate* unmanaged<AtkUnitBase*, AtkEventType, int, AtkEvent*, AtkEventData*, void>)&OnAddonReceiveEvent
            ),
            Slot.Open => new SlotPointers
            (
                (nint)(&mod->Open),
                (nint)OriginalVirtualTable->Open,
                (nint)(delegate* unmanaged<AtkUnitBase*, uint, byte>)&OnAddonOpen
            ),
            Slot.Close => new SlotPointers
            (
                (nint)(&mod->Close),
                (nint)OriginalVirtualTable->Close,
                (nint)(delegate* unmanaged<AtkUnitBase*, byte, byte>)&OnAddonClose
            ),
            Slot.Show => new SlotPointers
            (
                (nint)(&mod->Show),
                (nint)OriginalVirtualTable->Show,
                (nint)(delegate* unmanaged<AtkUnitBase*, byte, uint, void>)&OnAddonShow
            ),
            Slot.Hide => new SlotPointers
            (
                (nint)(&mod->Hide),
                (nint)OriginalVirtualTable->Hide,
                (nint)(delegate* unmanaged<AtkUnitBase*, byte, byte, uint, void>)&OnAddonHide
            ),
            Slot.OnMove => new SlotPointers
            (
                (nint)(&mod->OnMove),
                (nint)OriginalVirtualTable->OnMove,
                (nint)(delegate* unmanaged<AtkUnitBase*, void>)&OnAddonMove
            ),
            Slot.OnMouseOver => new SlotPointers
            (
                (nint)(&mod->OnMouseOver),
                (nint)OriginalVirtualTable->OnMouseOver,
                (nint)(delegate* unmanaged<AtkUnitBase*, void>)&OnAddonMouseOver
            ),
            Slot.OnMouseOut => new SlotPointers
            (
                (nint)(&mod->OnMouseOut),
                (nint)OriginalVirtualTable->OnMouseOut,
                (nint)(delegate* unmanaged<AtkUnitBase*, void>)&OnAddonMouseOut
            ),
            Slot.Focus => new SlotPointers
            (
                (nint)(&mod->Focus),
                (nint)OriginalVirtualTable->Focus,
                (nint)(delegate* unmanaged<AtkUnitBase*, void>)&OnAddonFocus
            ),
            Slot.OnFocusChange => new SlotPointers
            (
                (nint)(&mod->OnFocusChange),
                (nint)OriginalVirtualTable->OnFocusChange,
                (nint)(delegate* unmanaged<AtkUnitBase*, byte, void>)&OnAddonFocusChange
            ),
            _ => throw new ArgumentOutOfRangeException(nameof(slot), slot, null)
        };
    }

    private void FreeModifiedTable()
    {
        var table = ModifiedVirtualTable;

        if (table is null)
            return;

        ModifiedVirtualTable = null;
        IMemorySpace.Free(table, (ulong)(sizeof(nint) * VIRTUAL_TABLE_ENTRY_COUNT));
    }

    [Conditional("DEBUG")]
    private void LogEvent(bool loggingEnabled, [CallerMemberName] string caller = "")
    {
        if (loggingEnabled)
        {
            if (caller is "OnAddonUpdate" or "OnAddonDraw" or "OnAddonReceiveEvent" or "OnRequestedUpdate")
                return;

            Log.Debug("[{Caller}]: {AddonName}", caller, AddonName);
        }
    }
}
