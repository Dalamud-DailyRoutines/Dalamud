using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using Dalamud.Game.Agent.AgentArgTypes;
using Dalamud.Logging.Internal;
using FFXIVClientStructs.FFXIV.Client.System.Memory;
using FFXIVClientStructs.FFXIV.Client.UI.Agent;
using FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Game.Agent;

/// <summary>
///     Represents a class that holds references to an agents original and modified virtual table entries.
/// </summary>
/// REGION TODO: 国服特供一大堆性能与安全性优化。
internal unsafe class AgentVirtualTable : IDisposable
{
    private const int VIRTUAL_TABLE_ENTRY_COUNT = 60;

    private const bool ENABLE_LOGGING = false;

    private static readonly ModuleLog Log = new("AgentVT");

    private readonly AgentLifecycle lifecycleService;

    private readonly AgentReceiveEventArgs   receiveEventArgs;
    private readonly AgentReceiveEventArgs   receiveEventWithResultArgs;
    private readonly AgentArgs               showArgs;
    private readonly AgentArgs               hideArgs;
    private readonly AgentArgs               updateArgs;
    private readonly AgentGameEventArgs      gameEventArgs;
    private readonly AgentLevelChangeArgs    levelChangeArgs;
    private readonly AgentClassJobChangeArgs classJobChangeArgs;

    private uint activeSlotsMask;
    private int  disposed;

    /// <summary>
    ///     Initializes a new instance of the <see cref="AgentVirtualTable" /> class.
    /// </summary>
    /// <param name="agent">AgentInterface* for the agent to replace the table of.</param>
    /// <param name="agentId">Agent ID.</param>
    /// <param name="lifecycleService">Reference to AgentLifecycle service to callback and invoke listeners.</param>
    internal AgentVirtualTable(AgentInterface* agent, AgentId agentId, AgentLifecycle lifecycleService)
    {
        AgentInterface        = agent;
        AgentId               = agentId;
        this.lifecycleService = lifecycleService;

        receiveEventArgs = new AgentReceiveEventArgs
        {
            Agent   = agent,
            AgentId = agentId
        };
        receiveEventWithResultArgs = new AgentReceiveEventArgs
        {
            Agent   = agent,
            AgentId = agentId
        };
        showArgs = new AgentArgs
        {
            Agent   = agent,
            AgentId = agentId
        };
        hideArgs = new AgentArgs
        {
            Agent   = agent,
            AgentId = agentId
        };
        updateArgs = new AgentArgs
        {
            Agent   = agent,
            AgentId = agentId
        };
        gameEventArgs = new AgentGameEventArgs
        {
            Agent   = agent,
            AgentId = agentId
        };
        levelChangeArgs = new AgentLevelChangeArgs
        {
            Agent   = agent,
            AgentId = agentId
        };
        classJobChangeArgs = new AgentClassJobChangeArgs
        {
            Agent   = agent,
            AgentId = agentId
        };

        OriginalVirtualTable = agent->VirtualTable;

        var tableSize = (ulong)(sizeof(nint) * VIRTUAL_TABLE_ENTRY_COUNT);
        ModifiedVirtualTable = (AgentInterface.AgentInterfaceVirtualTable*)IMemorySpace.GetUISpace()->Malloc(tableSize, 8);
        NativeMemory.Copy(OriginalVirtualTable, ModifiedVirtualTable, (nuint)tableSize);

        SyncAllSlots();

        Interlocked.Exchange(ref *(nint*)&agent->VirtualTable, (nint)ModifiedVirtualTable);
    }

    internal enum Slot
    {
        ReceiveEvent,
        ReceiveEventWithResult,
        Show,
        Hide,
        Update,
        OnGameEvent,
        OnLevelChange,
        OnClassJobChange
    }

    /// <summary>
    ///     Gets the agent pointer associated with this virtual table.
    /// </summary>
    internal AgentInterface* AgentInterface { get; }

    /// <summary>
    ///     Gets the agent ID associated with this virtual table.
    /// </summary>
    internal AgentId AgentId { get; }

    /// <summary>
    ///     Gets the original virtual table address for this agent.
    /// </summary>
    internal AgentInterface.AgentInterfaceVirtualTable* OriginalVirtualTable { get; }

    /// <summary>
    ///     Gets the modified virtual address for this agent.
    /// </summary>
    internal AgentInterface.AgentInterfaceVirtualTable* ModifiedVirtualTable { get; private set; }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;

        if (AgentInterface is not null)
            Interlocked.Exchange(ref *(nint*)&AgentInterface->VirtualTable, (nint)OriginalVirtualTable);

        FreeModifiedTable();
    }

    internal void SyncAllSlots()
    {
        UpdateSlot(Slot.ReceiveEvent,           lifecycleService.HasListenersForSlot(Slot.ReceiveEvent,           AgentId));
        UpdateSlot(Slot.ReceiveEventWithResult, lifecycleService.HasListenersForSlot(Slot.ReceiveEventWithResult, AgentId));
        UpdateSlot(Slot.Show,                   lifecycleService.HasListenersForSlot(Slot.Show,                   AgentId));
        UpdateSlot(Slot.Hide,                   lifecycleService.HasListenersForSlot(Slot.Hide,                   AgentId));
        UpdateSlot(Slot.Update,                 lifecycleService.HasListenersForSlot(Slot.Update,                 AgentId));
        UpdateSlot(Slot.OnGameEvent,            lifecycleService.HasListenersForSlot(Slot.OnGameEvent,            AgentId));
        UpdateSlot(Slot.OnLevelChange,          lifecycleService.HasListenersForSlot(Slot.OnLevelChange,          AgentId));
        UpdateSlot(Slot.OnClassJobChange,       lifecycleService.HasListenersForSlot(Slot.OnClassJobChange,       AgentId));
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
    private static AtkValue* OnAgentReceiveEvent(AgentInterface* thisPtr, AtkValue* returnValue, AtkValue* values, uint valueCount, ulong eventKind)
    {
        if (!AgentLifecycle.TryGetTable(thisPtr, out var table))
            return returnValue;

        const uint SLOT_BIT    = 1u << (int)Slot.ReceiveEvent;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AgentReceiveEventArgs
                       {
                           Agent   = thisPtr,
                           AgentId = table.AgentId
                       } :
                       table.receiveEventArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        var result = returnValue;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.ReturnValue              = (nint)returnValue;
            args.AtkValues                = (nint)values;
            args.ValueCount               = valueCount;
            args.EventKind                = eventKind;

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PreReceiveEvent, args);

            returnValue = (AtkValue*)args.ReturnValue;
            values      = (AtkValue*)args.AtkValues;
            valueCount  = args.ValueCount;
            eventKind   = args.EventKind;
            result      = returnValue;

            try
            {
                if (!args.PreventOriginalRequested)
                {
                    result           = table.OriginalVirtualTable->ReceiveEvent(thisPtr, returnValue, values, valueCount, eventKind);
                    args.ReturnValue = (nint)result;
                }
                else if (result is not null)
                {
                    result->Type = AtkValueType.Bool;
                    result->Bool = false;
                }
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Agent ReceiveEvent. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PostReceiveEvent, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAgentReceiveEvent");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }

        return result;
    }

    [UnmanagedCallersOnly]
    private static AtkValue* OnAgentReceiveEventWithResult(AgentInterface* thisPtr, AtkValue* returnValue, AtkValue* values, uint valueCount, ulong eventKind)
    {
        if (!AgentLifecycle.TryGetTable(thisPtr, out var table))
            return returnValue;

        const uint SLOT_BIT    = 1u << (int)Slot.ReceiveEventWithResult;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AgentReceiveEventArgs
                       {
                           Agent   = thisPtr,
                           AgentId = table.AgentId
                       } :
                       table.receiveEventWithResultArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        var result = returnValue;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.ReturnValue              = (nint)returnValue;
            args.AtkValues                = (nint)values;
            args.ValueCount               = valueCount;
            args.EventKind                = eventKind;

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PreReceiveEventWithResult, args);

            returnValue = (AtkValue*)args.ReturnValue;
            values      = (AtkValue*)args.AtkValues;
            valueCount  = args.ValueCount;
            eventKind   = args.EventKind;
            result      = returnValue;

            try
            {
                if (!args.PreventOriginalRequested)
                {
                    result           = table.OriginalVirtualTable->ReceiveEventWithResult(thisPtr, returnValue, values, valueCount, eventKind);
                    args.ReturnValue = (nint)result;
                }
                else if (result is not null)
                {
                    result->Type = AtkValueType.Bool;
                    result->Bool = false;
                }
            }
            catch (Exception e)
            {
                Log.Error
                    (e, "Caught exception when calling original Agent ReceiveEventWithResult. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PostReceiveEventWithResult, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAgentReceiveEventWithResult");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }

        return result;
    }

    [UnmanagedCallersOnly]
    private static void OnAgentShow(AgentInterface* thisPtr)
    {
        if (!AgentLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.Show;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AgentArgs
                       {
                           Agent   = thisPtr,
                           AgentId = table.AgentId
                       } :
                       table.showArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PreShow, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->Show(thisPtr);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Agent Show. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PostShow, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAgentShow");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAgentHide(AgentInterface* thisPtr)
    {
        if (!AgentLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.Hide;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AgentArgs
                       {
                           Agent   = thisPtr,
                           AgentId = table.AgentId
                       } :
                       table.hideArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PreHide, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->Hide(thisPtr);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Agent Hide. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PostHide, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAgentHide");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAgentUpdate(AgentInterface* thisPtr, uint frameCount)
    {
        if (!AgentLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.Update;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AgentArgs
                       {
                           Agent   = thisPtr,
                           AgentId = table.AgentId
                       } :
                       table.updateArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PreUpdate, args);

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->Update(thisPtr, frameCount);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Agent Update. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PostUpdate, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAgentUpdate");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAgentGameEvent(AgentInterface* thisPtr, AgentGameEvent gameEvent)
    {
        if (!AgentLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.OnGameEvent;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AgentGameEventArgs
                       {
                           Agent   = thisPtr,
                           AgentId = table.AgentId
                       } :
                       table.gameEventArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.GameEvent                = (int)gameEvent;

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PreGameEvent, args);

            gameEvent = (AgentGameEvent)args.GameEvent;

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->OnGameEvent(thisPtr, gameEvent);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Agent OnGameEvent. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PostGameEvent, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAgentGameEvent");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnAgentLevelChange(AgentInterface* thisPtr, byte classJobId, ushort level)
    {
        if (!AgentLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.OnLevelChange;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AgentLevelChangeArgs
                       {
                           Agent   = thisPtr,
                           AgentId = table.AgentId
                       } :
                       table.levelChangeArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.ClassJobId               = classJobId;
            args.Level                    = level;

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PreLevelChange, args);

            classJobId = args.ClassJobId;
            level      = args.Level;

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->OnLevelChange(thisPtr, classJobId, level);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Agent OnLevelChange. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PostLevelChange, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnAgentLevelChange");
        }
        finally
        {
            if (!isReentrant)
                table.activeSlotsMask &= ~SLOT_BIT;
        }
    }

    [UnmanagedCallersOnly]
    private static void OnClassJobChange(AgentInterface* thisPtr, byte classJobId)
    {
        if (!AgentLifecycle.TryGetTable(thisPtr, out var table))
            return;

        const uint SLOT_BIT    = 1u << (int)Slot.OnClassJobChange;
        var        isReentrant = (table.activeSlotsMask & SLOT_BIT) != 0;
        var args = isReentrant ?
                       new AgentClassJobChangeArgs
                       {
                           Agent   = thisPtr,
                           AgentId = table.AgentId
                       } :
                       table.classJobChangeArgs;

        if (!isReentrant)
            table.activeSlotsMask |= SLOT_BIT;

        try
        {
            table.LogEvent(ENABLE_LOGGING);

            args.PreventOriginalRequested = false;
            args.ClassJobId               = classJobId;

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PreClassJobChange, args);

            classJobId = args.ClassJobId;

            try
            {
                if (!args.PreventOriginalRequested)
                    table.OriginalVirtualTable->OnClassJobChange(thisPtr, classJobId);
            }
            catch (Exception e)
            {
                Log.Error(e, "Caught exception when calling original Agent OnClassJobChange. This may be a bug in the game or another plugin hooking this method");
            }

            table.lifecycleService.InvokeListenersSafely(AgentEvent.PostClassJobChange, args);
        }
        catch (Exception e)
        {
            Log.Error(e, "Caught exception from Dalamud when attempting to process OnClassJobChange");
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
            Slot.ReceiveEvent => new SlotPointers
            (
                (nint)(&mod->ReceiveEvent),
                (nint)OriginalVirtualTable->ReceiveEvent,
                (nint)(delegate* unmanaged<AgentInterface*, AtkValue*, AtkValue*, uint, ulong, AtkValue*>)&OnAgentReceiveEvent
            ),
            Slot.ReceiveEventWithResult => new SlotPointers
            (
                (nint)(&mod->ReceiveEventWithResult),
                (nint)OriginalVirtualTable->ReceiveEventWithResult,
                (nint)(delegate* unmanaged<AgentInterface*, AtkValue*, AtkValue*, uint, ulong, AtkValue*>)&OnAgentReceiveEventWithResult
            ),
            Slot.Show => new SlotPointers
            (
                (nint)(&mod->Show),
                (nint)OriginalVirtualTable->Show,
                (nint)(delegate* unmanaged<AgentInterface*, void>)&OnAgentShow
            ),
            Slot.Hide => new SlotPointers
            (
                (nint)(&mod->Hide),
                (nint)OriginalVirtualTable->Hide,
                (nint)(delegate* unmanaged<AgentInterface*, void>)&OnAgentHide
            ),
            Slot.Update => new SlotPointers
            (
                (nint)(&mod->Update),
                (nint)OriginalVirtualTable->Update,
                (nint)(delegate* unmanaged<AgentInterface*, uint, void>)&OnAgentUpdate
            ),
            Slot.OnGameEvent => new SlotPointers
            (
                (nint)(&mod->OnGameEvent),
                (nint)OriginalVirtualTable->OnGameEvent,
                (nint)(delegate* unmanaged<AgentInterface*, AgentGameEvent, void>)&OnAgentGameEvent
            ),
            Slot.OnLevelChange => new SlotPointers
            (
                (nint)(&mod->OnLevelChange),
                (nint)OriginalVirtualTable->OnLevelChange,
                (nint)(delegate* unmanaged<AgentInterface*, byte, ushort, void>)&OnAgentLevelChange
            ),
            Slot.OnClassJobChange => new SlotPointers
            (
                (nint)(&mod->OnClassJobChange),
                (nint)OriginalVirtualTable->OnClassJobChange,
                (nint)(delegate* unmanaged<AgentInterface*, byte, void>)&OnClassJobChange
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
            if (caller is "OnAgentUpdate" || AgentId is AgentId.PadMouseMode)
                return;

            Log.Debug("[{Caller}]: {AgentId}", caller, AgentId);
        }
    }
}
