using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Addon.Lifecycle;
using Dalamud.Game.Addon.Lifecycle.AddonArgTypes;
using Dalamud.Game.NativeUi;
using Dalamud.Game.Tooltip.Classes;
using Dalamud.Game.Tooltip.Nodes;
using Dalamud.Game.Tooltip.TooltipArgTypes;
using Dalamud.Internal.AddonToolkit.BaseTypes;
using Dalamud.Internal.AddonToolkit.Enums;
using Dalamud.Logging.Internal;
using FFXIVClientStructs.FFXIV.Client.UI;
using FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Game.Tooltip;

[ServiceManager.EarlyLoadedService]
internal sealed class Tooltip : IInternalDisposableService
{
    private static readonly ModuleLog Log = ModuleLog.Create<Tooltip>();

    [ServiceManager.ServiceDependency]
    private readonly Framework framework = Service<Framework>.Get();

    [ServiceManager.ServiceDependency]
    private readonly AddonLifecycle addonLifecycle = Service<AddonLifecycle>.Get();

    [ServiceManager.ServiceDependency]
    private readonly DalamudConfiguration dalamudConfiguration = Service<DalamudConfiguration>.Get();

    // 保证 AddonToolkit 在构造任何原生提示节点前完成初始化。
    [ServiceManager.ServiceDependency]
    private readonly NativeOverlay nativeOverlay = Service<NativeOverlay>.Get();

    private readonly AddonLifecycleEventListener preRequestedUpdateListener;
    private readonly AddonLifecycleEventListener postRequestedUpdateListener;

    private readonly Dictionary<TooltipType, List<PluginTooltipInfo>> pendingTooltipNodes = [];
    private readonly List<NodeBase>                                   attachedNodes       = [];
    private readonly Lock                                             listenerLock        = new();

    private bool isDisposing;

    [ServiceManager.ServiceConstructor]
    private Tooltip()
    {
        _ = this.nativeOverlay;

        this.preRequestedUpdateListener = new AddonLifecycleEventListener
            (AddonEvent.PreRequestedUpdate, ITEM_DETAIL_ADDON_NAME, this.OnItemDetailPreRequestedUpdate);
        this.postRequestedUpdateListener = new AddonLifecycleEventListener
            (AddonEvent.PostRequestedUpdate, ITEM_DETAIL_ADDON_NAME, this.OnItemDetailPostRequestedUpdate);

        this.addonLifecycle.RegisterListener(this.preRequestedUpdateListener);
        this.addonLifecycle.RegisterListener(this.postRequestedUpdateListener);
    }

    internal ImmutableList<TooltipEventListener> EventListeners { get; private set; } = [];

    public void DisposeService()
    {
        this.isDisposing = true;

        this.addonLifecycle.UnregisterListener(this.preRequestedUpdateListener);
        this.addonLifecycle.UnregisterListener(this.postRequestedUpdateListener);

        if (!this.framework.IsFrameworkUnloading)
        {
            if (this.framework.IsInFrameworkUpdateThread)
                this.RemoveAttachedNodes();
            else
                _ = this.framework.RunOnFrameworkThread(this.RemoveAttachedNodes);
        }
    }

    internal void RegisterListener(TooltipEventListener listener)
    {
        using var scope = this.listenerLock.EnterScope();

        this.EventListeners = this.EventListeners.Add(listener);
    }

    internal void UnregisterListener(TooltipEventListener listener)
    {
        listener.IsRequestedToClear = true;

        using var scope = this.listenerLock.EnterScope();

        this.EventListeners = this.EventListeners.Remove(listener);
    }

    private static unsafe bool ShouldSkipUpdate(AddonRequestedUpdateArgs requestedUpdateArgs)
    {
        var numberArrays = (NumberArrayData**)requestedUpdateArgs.NumberArrayData;
        if (numberArrays is null)
            return true;

        var itemDetailNumberArray = numberArrays[(int)NumberArrayType.ItemDetail];
        if (itemDetailNumberArray is null)
            return true;

        if (itemDetailNumberArray->IntArray[0] is 0)
            return true;

        var isRebuilding = itemDetailNumberArray->IntArray[3];
        return isRebuilding is 0;
    }

    private static unsafe void ResetHintOffset()
    {
        var unitManager = RaptureAtkUnitManager.Instance();
        if (unitManager is null)
            return;

        var addon = unitManager->GetAddonByName(ITEM_DETAIL_ADDON_NAME);
        if (addon is null)
            return;

        Marshal.WriteInt16((nint)addon, HINT_OFFSET_FIELD, DEFAULT_HINT_OFFSET);
    }

    private void DisposePendingNodes(TooltipType? filterType = null)
    {
        if (filterType is { } targetType)
        {
            if (!this.pendingTooltipNodes.TryGetValue(targetType, out var list))
                return;

            foreach (var entry in list)
                entry.TooltipNode.Dispose();

            list.Clear();
            return;
        }

        foreach (var list in this.pendingTooltipNodes.Values)
        {
            foreach (var entry in list)
                entry.TooltipNode.Dispose();

            list.Clear();
        }
    }

    private void RemoveAttachedNodes()
    {
        this.DisposePendingNodes();

        if (this.attachedNodes.Count is 0)
            return;

        foreach (var node in this.attachedNodes)
            node.Dispose();

        this.attachedNodes.Clear();

        ResetHintOffset();
    }

    private unsafe void OnItemDetailPreRequestedUpdate(AddonEvent type, AddonArgs args)
    {
        if (this.isDisposing || args is not AddonRequestedUpdateArgs requestedUpdateArgs)
            return;

        if (ShouldSkipUpdate(requestedUpdateArgs))
            return;

        this.DisposePendingNodes(TooltipType.Item);

        foreach (var node in this.attachedNodes)
            node.Dispose();

        this.attachedNodes.Clear();

        var heightChange = 0;

        foreach (var listener in this.EventListeners)
        {
            if (listener.TooltipType is not TooltipType.Item || listener.IsRequestedToClear)
                continue;

            if (this.dalamudConfiguration.TooltipIgnore.Contains(listener.SourceInternalName))
                continue;

            if (!this.dalamudConfiguration.TooltipOrder.Contains(listener.SourceInternalName))
                this.dalamudConfiguration.TooltipOrder.Add(listener.SourceInternalName);

            var newTooltipData = new ItemTooltipArgs
            {
                AddonPointer           = args.Addon,
                NumberArrayDataPointer = (NumberArrayData**)requestedUpdateArgs.NumberArrayData,
                StringArrayDataRoot    = (StringArrayData**)requestedUpdateArgs.StringArrayData,
                SourcePluginName       = listener.SourcePluginName
            };

            CustomTooltipNode? builtNode = null;

            try
            {
                listener.ListenerDelegate(TooltipType.Item, newTooltipData);
                builtNode = newTooltipData.BuildTooltipNode();
            }
            catch (Exception e)
            {
                Log.Error(e, "Exception during ITooltip Listener Invoke");
            }

            if (builtNode is null)
                continue;

            builtNode.Height = MathF.Max(builtNode.Height, MIN_TOOLTIP_HEIGHT);

            var tooltipNodeInfo = new PluginTooltipInfo
            {
                SourcePluginName   = listener.SourcePluginName,
                SourceInternalName = listener.SourceInternalName,
                TooltipNode        = builtNode
            };

            heightChange += (ushort)(tooltipNodeInfo.TooltipNode.Height - TOOLTIP_STACK_OVERLAP);

            if (!this.pendingTooltipNodes.TryGetValue(TooltipType.Item, out var pendingList))
            {
                pendingList                                = [];
                this.pendingTooltipNodes[TooltipType.Item] = pendingList;
            }

            pendingList.Add(tooltipNodeInfo);
        }

        Marshal.WriteInt16(args.Addon.Address, HINT_OFFSET_FIELD, (short)(heightChange + DEFAULT_HINT_OFFSET));
    }

    private unsafe void OnItemDetailPostRequestedUpdate(AddonEvent type, AddonArgs args)
    {
        if (this.isDisposing || args is not AddonRequestedUpdateArgs requestedUpdateArgs)
            return;

        if (ShouldSkipUpdate(requestedUpdateArgs))
            return;

        if (!this.pendingTooltipNodes.TryGetValue(TooltipType.Item, out var itemTooltipEntries) || itemTooltipEntries.Count is 0)
            return;

        var addonPointer = (AtkUnitBase*)args.Addon.Address;

        if (addonPointer is null || addonPointer->WindowNode is null)
        {
            this.DisposePendingNodes(TooltipType.Item);
            return;
        }

        var orderingMap = new Dictionary<string, int>(this.dalamudConfiguration.TooltipOrder.Count);
        for (var i = 0; i < this.dalamudConfiguration.TooltipOrder.Count; i++)
            orderingMap.TryAdd(this.dalamudConfiguration.TooltipOrder[i], i);

        var orderedTooltips = itemTooltipEntries
            .OrderBy(entry => orderingMap.GetValueOrDefault(entry.SourceInternalName, int.MaxValue));

        var yPosition = 0.0f;

        foreach (var tooltipEntry in orderedTooltips)
        {
            var tooltipNode = tooltipEntry.TooltipNode;

            tooltipNode.Y =  addonPointer->WindowNode->Height + yPosition - TOOLTIP_STACK_OVERLAP;
            yPosition     += tooltipNode.Height                           - TOOLTIP_STACK_OVERLAP;

            tooltipNode.AttachNode(addonPointer->WindowNode, NodePosition.AfterTarget);
            this.attachedNodes.Add(tooltipNode);
        }

        itemTooltipEntries.Clear();
    }

    #region 常量

    private const string ITEM_DETAIL_ADDON_NAME = "ItemDetail";
    private const int    HINT_OFFSET_FIELD      = 0x390;
    private const short  DEFAULT_HINT_OFFSET    = -14;
    private const float  MIN_TOOLTIP_HEIGHT     = 96.0f;
    private const float  TOOLTIP_STACK_OVERLAP  = 4.0f;

    #endregion
}
