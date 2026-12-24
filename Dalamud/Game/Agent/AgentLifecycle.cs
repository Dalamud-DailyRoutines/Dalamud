using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Dalamud.Game.Agent.AgentArgTypes;
using Dalamud.Hooking;
using Dalamud.Logging.Internal;
using FFXIVClientStructs.FFXIV.Client.UI;
using FFXIVClientStructs.FFXIV.Client.UI.Agent;

namespace Dalamud.Game.Agent;

/// <summary>
///     This class provides events for in-game agent lifecycles.
/// </summary>
/// REGION TODO: 国服特供一大堆性能与安全性优化。
[ServiceManager.EarlyLoadedService]
internal unsafe class AgentLifecycle : IInternalDisposableService
{
    private const AgentId WILDCARD_AGENT_ID = (AgentId)uint.MaxValue;

    private static readonly ModuleLog                              Log                   = new("AgentLifecycle");
    private static readonly Dictionary<nint, AgentVirtualTable>    TablesByAgent         = [];
    private static readonly Dictionary<AgentId, AgentVirtualTable> TablesById            = [];
    private static readonly ConcurrentDictionary<nint, nint>       OriginalVirtualTables = new();

    [ServiceManager.ServiceDependency]
    private readonly Framework framework = Service<Framework>.Get();

    private Hook<AgentModule.Delegates.Ctor>? onInitializeAgentsHook;
    private int                               invokingDepth;
    private bool                              areVirtualTablesReplaced;

    [ServiceManager.ServiceConstructor]
    private AgentLifecycle() => InitializeAgentLifecycle();

    /// <summary>
    ///     Gets a value indicating whether AgentLifecycle is Enabled.
    /// </summary>
    internal bool IsEnabled { get; private set; }

    /// <summary>
    ///     Gets a list of all AgentLifecycle Event Listeners.
    /// </summary>
    /// <br />
    /// Mapping is: EventType -> ListenerList
    internal Dictionary<AgentEvent, Dictionary<AgentId, HashSet<AgentLifecycleEventListener>>> EventListeners { get; } = [];

    /// <inheritdoc />
    void IInternalDisposableService.DisposeService() => UnloadAgentLifecycle();

    /// <summary>
    ///     Resolves a virtual table address to the original virtual table address.
    /// </summary>
    /// <param name="tableAddress">The modified address to resolve.</param>
    /// <returns>The original address.</returns>
    internal static AgentInterface.AgentInterfaceVirtualTable* GetOriginalVirtualTable(AgentInterface.AgentInterfaceVirtualTable* tableAddress)
    {
        if (OriginalVirtualTables.TryGetValue((nint)tableAddress, out var originalAddress))
            return (AgentInterface.AgentInterfaceVirtualTable*)originalAddress;

        return null;
    }

    internal static bool TryGetTable(AgentInterface* agent, [NotNullWhen(true)] out AgentVirtualTable? table)
        => TablesByAgent.TryGetValue((nint)agent, out table);

    /// <summary>
    ///     Replaces all native Agent Virtual Tables with Modified Virtual Tables to intercept agent events.
    /// </summary>
    /// <remarks>
    ///     This function will only queue the actual table initialization to be handled appropriately with current game state.
    /// </remarks>
    internal void InitializeAgentLifecycle()
    {
        IsEnabled = true;

        if (areVirtualTablesReplaced)
            return;

        var agentModuleInstance = AgentModule.Instance();

        if (agentModuleInstance is not null)
            framework.RunOnFrameworkThread(() => ReplaceVirtualTables(agentModuleInstance));
        else
        {
            onInitializeAgentsHook ??= Hook<AgentModule.Delegates.Ctor>.FromAddress
            (
                (nint)AgentModule.MemberFunctionPointers.Ctor,
                OnAgentModuleInitialize
            );
            onInitializeAgentsHook.Enable();
        }
    }

    /// <summary>
    ///     Restores all agents original Virtual Tables.
    /// </summary>
    internal void UnloadAgentLifecycle()
    {
        IsEnabled = false;

        onInitializeAgentsHook?.Dispose();
        onInitializeAgentsHook = null;

        framework.RunOnFrameworkThread
        (() =>
            {
                OriginalVirtualTables.Clear();
                TablesById.Clear();

                var tables = new List<AgentVirtualTable>(TablesByAgent.Values);
                TablesByAgent.Clear();

                foreach (var entry in tables)
                    entry.Dispose();

                areVirtualTablesReplaced = false;
            }
        );
    }

    /// <summary>
    ///     Register a listener for the target event and agent.
    /// </summary>
    /// <param name="listener">The listener to register.</param>
    internal void RegisterListener(AgentLifecycleEventListener listener)
    {
        if (invokingDepth > 0)
            framework.RunOnTick(() => RegisterListenerMethod(listener));
        else
            framework.RunOnFrameworkThread(() => RegisterListenerMethod(listener));
    }

    /// <summary>
    ///     Unregisters the listener from events.
    /// </summary>
    /// <param name="listener">The listener to unregister.</param>
    internal void UnregisterListener(AgentLifecycleEventListener? listener)
    {
        if (listener is null)
            return;
        listener.IsRequestedToClear = true;

        if (invokingDepth > 0)
            framework.RunOnTick(() => UnregisterListenerMethod(listener));
        else
            framework.RunOnFrameworkThread(() => UnregisterListenerMethod(listener));
    }

    /// <summary>
    ///     Invoke listeners for the specified event type.
    /// </summary>
    /// <param name="eventType">Event Type.</param>
    /// <param name="args">AgentArgs.</param>
    /// <param name="blame">What to blame on errors.</param>
    internal void InvokeListenersSafely(AgentEvent eventType, AgentArgs args, [CallerMemberName] string blame = "")
    {
        invokingDepth++;

        try
        {
            if (!EventListeners.TryGetValue(eventType, out var agentListeners))
                return;

            if (agentListeners.TryGetValue(WILDCARD_AGENT_ID, out var globalListeners))
            {
                foreach (var listener in globalListeners)
                {
                    if (listener.IsRequestedToClear)
                        continue;

                    try
                    {
                        listener.FunctionDelegate.Invoke(eventType, args);
                    }
                    catch (Exception e)
                    {
                        Log.Error(e, "Exception in {Blame} during {EventType} invoke, for global agent event listener", blame, eventType);
                    }
                }
            }

            if (agentListeners.TryGetValue(args.AgentId, out var agentListener))
            {
                foreach (var listener in agentListener)
                {
                    if (listener.IsRequestedToClear)
                        continue;

                    try
                    {
                        listener.FunctionDelegate.Invoke(eventType, args);
                    }
                    catch (Exception e)
                    {
                        Log.Error(e, "Exception in {Blame} during {EventType} invoke, for specific agent {AgentId}", blame, eventType, args.AgentId);
                    }
                }
            }
        }
        finally
        {
            invokingDepth--;
        }
    }

    internal bool HasListenersForSlot(AgentVirtualTable.Slot slot, AgentId agentId)
    {
        var (preEvent, postEvent) = GetEventsForSlot(slot);

        return HasListenerForEvent(preEvent, agentId) || HasListenerForEvent(postEvent, agentId);
    }

    private static (AgentEvent PreEvent, AgentEvent PostEvent) GetEventsForSlot(AgentVirtualTable.Slot slot)
        => slot switch
        {
            AgentVirtualTable.Slot.ReceiveEvent           => (AgentEvent.PreReceiveEvent, AgentEvent.PostReceiveEvent),
            AgentVirtualTable.Slot.ReceiveEventWithResult => (AgentEvent.PreReceiveEventWithResult, AgentEvent.PostReceiveEventWithResult),
            AgentVirtualTable.Slot.Show                   => (AgentEvent.PreShow, AgentEvent.PostShow),
            AgentVirtualTable.Slot.Hide                   => (AgentEvent.PreHide, AgentEvent.PostHide),
            AgentVirtualTable.Slot.Update                 => (AgentEvent.PreUpdate, AgentEvent.PostUpdate),
            AgentVirtualTable.Slot.OnGameEvent            => (AgentEvent.PreGameEvent, AgentEvent.PostGameEvent),
            AgentVirtualTable.Slot.OnLevelChange          => (AgentEvent.PreLevelChange, AgentEvent.PostLevelChange),
            AgentVirtualTable.Slot.OnClassJobChange       => (AgentEvent.PreClassJobChange, AgentEvent.PostClassJobChange),
            _                                             => throw new ArgumentOutOfRangeException(nameof(slot), slot, null)
        };

    private static AgentVirtualTable.Slot GetSlotForEvent(AgentEvent eventType)
        => eventType switch
        {
            AgentEvent.PreReceiveEvent or AgentEvent.PostReceiveEvent => AgentVirtualTable.Slot.ReceiveEvent,
            AgentEvent.PreReceiveEventWithResult or AgentEvent.PostReceiveEventWithResult => AgentVirtualTable.Slot.ReceiveEventWithResult,
            AgentEvent.PreShow or AgentEvent.PostShow => AgentVirtualTable.Slot.Show,
            AgentEvent.PreHide or AgentEvent.PostHide => AgentVirtualTable.Slot.Hide,
            AgentEvent.PreUpdate or AgentEvent.PostUpdate => AgentVirtualTable.Slot.Update,
            AgentEvent.PreGameEvent or AgentEvent.PostGameEvent => AgentVirtualTable.Slot.OnGameEvent,
            AgentEvent.PreLevelChange or AgentEvent.PostLevelChange => AgentVirtualTable.Slot.OnLevelChange,
            AgentEvent.PreClassJobChange or AgentEvent.PostClassJobChange => AgentVirtualTable.Slot.OnClassJobChange,
            _ => throw new ArgumentOutOfRangeException(nameof(eventType), eventType, null)
        };

    private bool HasListenerForEvent(AgentEvent eventType, AgentId agentId)
    {
        if (!EventListeners.TryGetValue(eventType, out var agentListeners))
            return false;

        if (agentListeners.TryGetValue(WILDCARD_AGENT_ID, out var globalListeners) && globalListeners.Count > 0)
            return true;

        return agentListeners.TryGetValue(agentId, out var specificListeners) && specificListeners.Count > 0;
    }

    private AgentModule* OnAgentModuleInitialize(AgentModule* thisPtr, UIModule* uiModule)
    {
        var ret = onInitializeAgentsHook!.Original(thisPtr, uiModule);

        try
        {
            ReplaceVirtualTables(thisPtr);

            onInitializeAgentsHook.Dispose();
            onInitializeAgentsHook = null;
        }
        catch (Exception e)
        {
            Log.Error(e, "Exception in AgentLifecycle during AgentModule Ctor");
        }

        return ret;
    }

    private void RegisterListenerMethod(AgentLifecycleEventListener listener)
    {
        ref var agentListeners = ref CollectionsMarshal.GetValueRefOrAddDefault(EventListeners, listener.EventType, out var eventExists);

        if (!eventExists || agentListeners is null)
            agentListeners = [];

        ref var listenerSet = ref CollectionsMarshal.GetValueRefOrAddDefault(agentListeners, listener.AgentId, out var agentExists);

        if (!agentExists || listenerSet is null)
            listenerSet = [];

        listenerSet.Add(listener);

        var slot = GetSlotForEvent(listener.EventType);
        SyncSlotForAgent(slot, listener.AgentId);
    }

    private void UnregisterListenerMethod(AgentLifecycleEventListener listener)
    {
        if (!EventListeners.TryGetValue(listener.EventType, out var agentListeners))
            return;

        if (!agentListeners.TryGetValue(listener.AgentId, out var listenerSet))
            return;

        listenerSet.Remove(listener);

        if (listenerSet.Count == 0)
        {
            agentListeners.Remove(listener.AgentId);

            if (agentListeners.Count == 0)
                EventListeners.Remove(listener.EventType);
        }

        var slot = GetSlotForEvent(listener.EventType);
        SyncSlotForAgent(slot, listener.AgentId);
    }

    private void SyncSlotForAgent(AgentVirtualTable.Slot slot, AgentId agentId)
    {
        if (agentId == WILDCARD_AGENT_ID)
        {
            foreach (var table in TablesByAgent.Values)
                table.UpdateSlot(slot, HasListenersForSlot(slot, table.AgentId));

            return;
        }

        if (!TablesById.TryGetValue(agentId, out var agentTable))
            return;

        agentTable.UpdateSlot(slot, HasListenersForSlot(slot, agentId));
    }

    private void ReplaceVirtualTables(AgentModule* agentModule)
    {
        if (!IsEnabled || areVirtualTablesReplaced)
            return;

        for (var index = 0; index < agentModule->Agents.Length; index++)
            try
            {
                var agent = agentModule->Agents[index].Value;

                if (agent is null)
                {
                    Log.Warning("Null Agent Found?");
                    continue;
                }

                if (TablesByAgent.ContainsKey((nint)agent))
                    continue;

                if (agent->VirtualTable is null || OriginalVirtualTables.ContainsKey((nint)agent->VirtualTable))
                    continue;

                var agentId = (AgentId)index;
                var table   = new AgentVirtualTable(agent, agentId, this);
                TablesByAgent[(nint)agent]                              = table;
                TablesById[agentId]                                     = table;
                OriginalVirtualTables[(nint)table.ModifiedVirtualTable] = (nint)table.OriginalVirtualTable;
            }
            catch (Exception e)
            {
                Log.Error(e, "Exception in AgentLifecycle during ReplaceVirtualTables");
            }

        areVirtualTablesReplaced = true;
    }
}
