using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Dalamud.Game.Addon.Lifecycle.AddonArgTypes;
using Dalamud.Hooking;
using Dalamud.Logging.Internal;
using FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Game.Addon.Lifecycle;

/// <summary>
///     This class provides events for in-game addon lifecycles.
/// </summary>
/// REGION TODO: 国服特供一大堆性能与安全性优化。
[ServiceManager.EarlyLoadedService]
internal unsafe class AddonLifecycle : IInternalDisposableService
{
    private static readonly ModuleLog                                   Log                   = ModuleLog.Create<AddonLifecycle>();
    private static readonly Dictionary<nint, AddonVirtualTable>         TablesByAddon         = [];
    private static readonly Dictionary<string, List<AddonVirtualTable>> TablesByName          = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<nint, nint>            OriginalVirtualTables = new();

    [ServiceManager.ServiceDependency]
    private readonly Framework framework = Service<Framework>.Get();

    private Hook<AtkUnitBase.Delegates.Initialize>? onInitializeAddonHook;
    private int                                     invokingDepth;

    [ServiceManager.ServiceConstructor]
    private AddonLifecycle() => InitializeAddonLifecycle();

    /// <summary>
    ///     Gets a value indicating whether AddonLifecycle is Enabled.
    /// </summary>
    internal bool IsEnabled { get; private set; }

    /// <summary>
    ///     Gets a list of all AddonLifecycle Event Listeners.
    /// </summary>
    /// <br />
    /// Mapping is: EventType -> AddonName -> ListenerList
    internal Dictionary<AddonEvent, Dictionary<string, HashSet<AddonLifecycleEventListener>>> EventListeners { get; } = [];

    /// <inheritdoc />
    void IInternalDisposableService.DisposeService() => UnloadAddonLifecycle();

    /// <summary>
    ///     Resolves a virtual table address to the original virtual table address.
    /// </summary>
    /// <param name="tableAddress">The modified address to resolve.</param>
    /// <returns>The original address.</returns>
    internal static AtkUnitBase.AtkUnitBaseVirtualTable* GetOriginalVirtualTable(AtkUnitBase.AtkUnitBaseVirtualTable* tableAddress)
    {
        if (OriginalVirtualTables.TryGetValue((nint)tableAddress, out var originalAddress))
            return (AtkUnitBase.AtkUnitBaseVirtualTable*)originalAddress;

        return null;
    }

    internal static bool TryGetTable(AtkUnitBase* addon, [NotNullWhen(true)] out AddonVirtualTable? table)
        => TablesByAddon.TryGetValue((nint)addon, out table);

    internal static void UnregisterTable(AddonVirtualTable table)
    {
        TablesByAddon.Remove((nint)table.AtkUnitBase);

        if (TablesByName.TryGetValue(table.AddonName, out var list))
        {
            list.Remove(table);

            if (list.Count == 0)
                TablesByName.Remove(table.AddonName);
        }

        if (table.ModifiedVirtualTable is not null)
            OriginalVirtualTables.TryRemove((nint)table.ModifiedVirtualTable, out _);
    }

    /// <summary>
    ///     Enables AddonLifecycle to replace addon virtual tables for relaying addon events.
    /// </summary>
    internal void InitializeAddonLifecycle()
    {
        IsEnabled = true;

        onInitializeAddonHook ??= Hook<AtkUnitBase.Delegates.Initialize>.FromAddress
        (
            (nint)AtkUnitBase.StaticVirtualTablePointer->Initialize,
            OnAddonInitialize
        );
        onInitializeAddonHook.Enable();

        framework.RunOnFrameworkThread(AttachExistingAddons);
    }

    /// <summary>
    ///     Restores all modified addon virtual tables, and disables AddonLifecycle.
    /// </summary>
    internal void UnloadAddonLifecycle()
    {
        IsEnabled = false;

        onInitializeAddonHook?.Dispose();
        onInitializeAddonHook = null;

        framework.RunOnFrameworkThread
        (() =>
            {
                OriginalVirtualTables.Clear();
                TablesByName.Clear();

                var tables = new List<AddonVirtualTable>(TablesByAddon.Values);
                TablesByAddon.Clear();

                foreach (var entry in tables)
                    entry.Dispose();
            }
        );
    }

    /// <summary>
    ///     Register a listener for the target event and addon.
    /// </summary>
    /// <param name="listener">The listener to register.</param>
    internal void RegisterListener(AddonLifecycleEventListener listener)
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
    internal void UnregisterListener(AddonLifecycleEventListener? listener)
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
    /// <param name="args">AddonArgs.</param>
    /// <param name="blame">What to blame on errors.</param>
    internal void InvokeListenersSafely(AddonEvent eventType, AddonArgs args, [CallerMemberName] string blame = "")
    {
        invokingDepth++;

        try
        {
            if (!EventListeners.TryGetValue(eventType, out var addonListeners))
                return;

            if (addonListeners.TryGetValue(string.Empty, out var globalListeners))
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
                        Log.Error(e, "Exception in {Blame} during {EventType} invoke, for global addon event listener", blame, eventType);
                    }
                }
            }

            if (addonListeners.TryGetValue(args.AddonName, out var addonListener))
            {
                foreach (var listener in addonListener)
                {
                    if (listener.IsRequestedToClear)
                        continue;

                    try
                    {
                        listener.FunctionDelegate.Invoke(eventType, args);
                    }
                    catch (Exception e)
                    {
                        Log.Error(e, "Exception in {Blame} during {EventType} invoke, for specific addon {AddonName}", blame, eventType, args.AddonName);
                    }
                }
            }
        }
        finally
        {
            invokingDepth--;
        }
    }

    internal bool HasListenersForSlot(AddonVirtualTable.Slot slot, string addonName)
    {
        var (preEvent, postEvent) = GetEventsForSlot(slot);

        if (HasListenerForEvent(preEvent, addonName))
            return true;

        return postEvent.HasValue && HasListenerForEvent(postEvent.Value, addonName);
    }

    private static (AddonEvent PreEvent, AddonEvent? PostEvent) GetEventsForSlot(AddonVirtualTable.Slot slot)
        => slot switch
        {
            AddonVirtualTable.Slot.OnSetup           => (AddonEvent.PreSetup, AddonEvent.PostSetup),
            AddonVirtualTable.Slot.Finalizer         => (AddonEvent.PreFinalize, null),
            AddonVirtualTable.Slot.Draw              => (AddonEvent.PreDraw, AddonEvent.PostDraw),
            AddonVirtualTable.Slot.Update            => (AddonEvent.PreUpdate, AddonEvent.PostUpdate),
            AddonVirtualTable.Slot.OnRefresh         => (AddonEvent.PreRefresh, AddonEvent.PostRefresh),
            AddonVirtualTable.Slot.OnRequestedUpdate => (AddonEvent.PreRequestedUpdate, AddonEvent.PostRequestedUpdate),
            AddonVirtualTable.Slot.ReceiveEvent      => (AddonEvent.PreReceiveEvent, AddonEvent.PostReceiveEvent),
            AddonVirtualTable.Slot.Open              => (AddonEvent.PreOpen, AddonEvent.PostOpen),
            AddonVirtualTable.Slot.Close             => (AddonEvent.PreClose, AddonEvent.PostClose),
            AddonVirtualTable.Slot.Show              => (AddonEvent.PreShow, AddonEvent.PostShow),
            AddonVirtualTable.Slot.Hide              => (AddonEvent.PreHide, AddonEvent.PostHide),
            AddonVirtualTable.Slot.OnMove            => (AddonEvent.PreMove, AddonEvent.PostMove),
            AddonVirtualTable.Slot.OnMouseOver       => (AddonEvent.PreMouseOver, AddonEvent.PostMouseOver),
            AddonVirtualTable.Slot.OnMouseOut        => (AddonEvent.PreMouseOut, AddonEvent.PostMouseOut),
            AddonVirtualTable.Slot.Focus             => (AddonEvent.PreFocus, AddonEvent.PostFocus),
            AddonVirtualTable.Slot.OnFocusChange     => (AddonEvent.PreFocusChanged, AddonEvent.PostFocusChanged),
            _                                        => throw new ArgumentOutOfRangeException(nameof(slot), slot, null)
        };

    private static AddonVirtualTable.Slot GetSlotForEvent(AddonEvent eventType)
        => eventType switch
        {
            AddonEvent.PreSetup or AddonEvent.PostSetup                     => AddonVirtualTable.Slot.OnSetup,
            AddonEvent.PreFinalize                                          => AddonVirtualTable.Slot.Finalizer,
            AddonEvent.PreDraw or AddonEvent.PostDraw                       => AddonVirtualTable.Slot.Draw,
            AddonEvent.PreUpdate or AddonEvent.PostUpdate                   => AddonVirtualTable.Slot.Update,
            AddonEvent.PreRefresh or AddonEvent.PostRefresh                 => AddonVirtualTable.Slot.OnRefresh,
            AddonEvent.PreRequestedUpdate or AddonEvent.PostRequestedUpdate => AddonVirtualTable.Slot.OnRequestedUpdate,
            AddonEvent.PreReceiveEvent or AddonEvent.PostReceiveEvent       => AddonVirtualTable.Slot.ReceiveEvent,
            AddonEvent.PreOpen or AddonEvent.PostOpen                       => AddonVirtualTable.Slot.Open,
            AddonEvent.PreClose or AddonEvent.PostClose                     => AddonVirtualTable.Slot.Close,
            AddonEvent.PreShow or AddonEvent.PostShow                       => AddonVirtualTable.Slot.Show,
            AddonEvent.PreHide or AddonEvent.PostHide                       => AddonVirtualTable.Slot.Hide,
            AddonEvent.PreMove or AddonEvent.PostMove                       => AddonVirtualTable.Slot.OnMove,
            AddonEvent.PreMouseOver or AddonEvent.PostMouseOver             => AddonVirtualTable.Slot.OnMouseOver,
            AddonEvent.PreMouseOut or AddonEvent.PostMouseOut               => AddonVirtualTable.Slot.OnMouseOut,
            AddonEvent.PreFocus or AddonEvent.PostFocus                     => AddonVirtualTable.Slot.Focus,
            AddonEvent.PreFocusChanged or AddonEvent.PostFocusChanged       => AddonVirtualTable.Slot.OnFocusChange,
            _                                                               => throw new ArgumentOutOfRangeException(nameof(eventType), eventType, null)
        };

    private bool HasListenerForEvent(AddonEvent eventType, string addonName)
    {
        if (!EventListeners.TryGetValue(eventType, out var addonListeners))
            return false;

        if (addonListeners.TryGetValue(string.Empty, out var globalListeners) && globalListeners.Count > 0)
            return true;

        return addonListeners.TryGetValue(addonName, out var specificListeners) && specificListeners.Count > 0;
    }

    private void RegisterListenerMethod(AddonLifecycleEventListener listener)
    {
        ref var addonListeners = ref CollectionsMarshal.GetValueRefOrAddDefault(EventListeners, listener.EventType, out var eventExists);

        if (!eventExists || addonListeners is null)
            addonListeners = new Dictionary<string, HashSet<AddonLifecycleEventListener>>(StringComparer.Ordinal);

        ref var listenerSet = ref CollectionsMarshal.GetValueRefOrAddDefault(addonListeners, listener.AddonName, out var addonExists);

        if (!addonExists || listenerSet is null)
            listenerSet = [];

        listenerSet.Add(listener);

        var slot = GetSlotForEvent(listener.EventType);
        SyncSlotForAddon(slot, listener.AddonName);
    }

    private void UnregisterListenerMethod(AddonLifecycleEventListener listener)
    {
        if (!EventListeners.TryGetValue(listener.EventType, out var addonListeners))
            return;

        if (!addonListeners.TryGetValue(listener.AddonName, out var listenerSet))
            return;

        listenerSet.Remove(listener);

        if (listenerSet.Count == 0)
        {
            addonListeners.Remove(listener.AddonName);

            if (addonListeners.Count == 0)
                EventListeners.Remove(listener.EventType);
        }

        var slot = GetSlotForEvent(listener.EventType);
        SyncSlotForAddon(slot, listener.AddonName);
    }

    private void SyncSlotForAddon(AddonVirtualTable.Slot slot, string addonName)
    {
        if (addonName.Length == 0)
        {
            foreach (var table in TablesByAddon.Values)
                table.UpdateSlot(slot, HasListenersForSlot(slot, table.AddonName));

            return;
        }

        if (!TablesByName.TryGetValue(addonName, out var tables))
            return;

        var shouldHook = HasListenersForSlot(slot, addonName);

        foreach (var table in tables)
            table.UpdateSlot(slot, shouldHook);
    }

    private void AttachExistingAddons()
    {
        if (!IsEnabled)
            return;

        var atkStage = AtkStage.Instance();

        if (atkStage is null)
            return;

        var unitManager = atkStage->RaptureAtkUnitManager;

        if (unitManager is null)
            return;

        ref var loadedUnits = ref unitManager->AllLoadedUnitsList;

        for (var i = 0; i < loadedUnits.Count; i++)
        {
            var addon = loadedUnits.Entries[i].Value;

            if (addon is null)
                continue;

            try
            {
                AttachAddon(addon);
            }
            catch (Exception e)
            {
                Log.Error(e, "Exception in AddonLifecycle during AttachExistingAddons");
            }
        }
    }

    private void AttachAddon(AtkUnitBase* addon)
    {
        if (!IsEnabled || addon is null)
            return;

        if (TablesByAddon.ContainsKey((nint)addon))
            return;

        if (addon->VirtualTable is null || OriginalVirtualTables.ContainsKey((nint)addon->VirtualTable))
            return;

        var table = new AddonVirtualTable(addon, this);
        TablesByAddon[(nint)addon] = table;

        ref var nameList = ref CollectionsMarshal.GetValueRefOrAddDefault(TablesByName, table.AddonName, out var listExists);

        if (!listExists || nameList is null)
            nameList = [];

        nameList.Add(table);
        OriginalVirtualTables[(nint)table.ModifiedVirtualTable] = (nint)table.OriginalVirtualTable;
    }

    private void OnAddonInitialize(AtkUnitBase* addon)
    {
        try
        {
            LogInitialize(addon->NameString);
            AttachAddon(addon);
        }
        catch (Exception e)
        {
            Log.Error(e, "Exception in AddonLifecycle during OnAddonInitialize");
        }

        onInitializeAddonHook!.Original(addon);
    }

    [Conditional("DEBUG")]
    private static void LogInitialize(string addonName) => Log.Debug("Initializing {AddonName}", addonName);
}
