using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;

using Dalamud.Internal.AddonToolkit.BaseTypes;
using Dalamud.Logging.Internal;

using FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Game.NativeUi;

internal sealed unsafe class OverlayAddon : NativeAddon
{
    private static readonly ModuleLog OverlayLog = ModuleLog.Create<OverlayAddon>();

    private readonly List<IOverlayNode> attachedNodes  = [];
    private readonly List<IOverlayNode> queuedNodes    = [];
    private readonly List<IOverlayNode> updateSnapshot = [];

    private uint nextNodeID = 1;

    [SetsRequiredMembers]
    public OverlayAddon(int depthLayer)
    {
        this.InternalName    = $"_DalamudOverlay_Layer{depthLayer}";
        this.Title           = "Dalamud Overlay Addon";
        this.Subtitle        = $"Layer {depthLayer}";
        this.DepthLayer      = depthLayer + 1;
        this.IsOverlayAddon  = true;
        this.HasWindowNode   = false;
        this.DisableClose    = true;
        this.RespectCloseAll = false;
    }

    internal bool HasNodes => this.attachedNodes.Count > 0 || this.queuedNodes.Count > 0;

    internal bool IsOverlayReady { get; private set; }

    protected override bool UsesWindowConfiguration => false;

    protected override bool CloseOnHide => false;

    public void AttachNode(IOverlayNode node)
    {
        if (this.queuedNodes.Contains(node) || this.attachedNodes.Contains(node))
        {
            OverlayLog.Warning("[OverlayAddon] Attempted to attach an already attached node {Name}", node.GetType().Name);
            return;
        }

        if (!this.IsOverlayReady || this.InternalAddon is null)
        {
            this.queuedNodes.Add(node);
            return;
        }

        this.AttachNodeCore(node);
        this.RefreshNativeLists();
    }

    public void DetachNode(IOverlayNode node)
    {
        this.queuedNodes.Remove(node);

        if (!this.attachedNodes.Remove(node))
            return;

        try
        {
            if (node.GetAsAtkResNode() is not null && this.InternalAddon is not null)
                node.PerformDetach(this.InternalAddon);
        }
        catch (Exception e)
        {
            OverlayLog.Error(e, "An exception occurred while detaching {NodeType}", node.GetType().Name);
        }

        this.RefreshNativeLists();
    }

    protected override void OnSetupComplete(AtkUnitBase* addon)
    {
        base.OnSetupComplete(addon);
        this.IsOverlayReady = true;

        if (this.queuedNodes.Count == 0)
            return;

        var pending = this.queuedNodes.ToArray();
        this.queuedNodes.Clear();

        foreach (var node in pending)
            this.AttachNodeCore(node);

        this.RefreshNativeLists();
    }

    protected override void OnUpdate(AtkUnitBase* addon)
    {
        base.OnUpdate(addon);

        if (!this.IsOverlayReady || this.attachedNodes.Count == 0)
            return;

        this.updateSnapshot.Clear();
        this.updateSnapshot.AddRange(this.attachedNodes);

        try
        {
            foreach (var node in this.updateSnapshot)
            {
                if (!this.attachedNodes.Contains(node))
                    continue;

                try
                {
                    node.Update();
                }
                catch (Exception e)
                {
                    OverlayLog.Error(e, "An exception occurred while updating {NodeType}", node.GetType().Name);
                }
            }
        }
        finally
        {
            this.updateSnapshot.Clear();
        }
    }

    protected override void OnFinalize(AtkUnitBase* addon)
    {
        this.IsOverlayReady = false;

        foreach (var node in this.attachedNodes)
        {
            try
            {
                if (node.GetAsAtkResNode() is not null && this.InternalAddon is not null)
                    node.PerformDetach(this.InternalAddon);

                if (!this.queuedNodes.Contains(node))
                    this.queuedNodes.Add(node);
            }
            catch (Exception e)
            {
                OverlayLog.Error(e, "An exception occurred while detaching {NodeType}", node.GetType().Name);
            }
        }

        this.attachedNodes.Clear();
        this.RefreshNativeLists();

        base.OnFinalize(addon);
    }

    internal override void OnInternalDispose() => this.IsOverlayReady = false;

    private void AttachNodeCore(IOverlayNode node)
    {
        var nodePointer = node.GetAsAtkResNode();
        if (nodePointer is null || this.InternalAddon is null)
            return;

        nodePointer->NodeId = this.nextNodeID++;

        try
        {
            node.PerformAttach(this.InternalAddon);
            this.attachedNodes.Add(node);
        }
        catch (Exception e)
        {
            OverlayLog.Error(e, "An exception occurred while attaching {NodeType}", node.GetType().Name);
        }
    }

    private void RefreshNativeLists()
    {
        if (this.InternalAddon is null)
            return;

        this.InternalAddon->UldManager.UpdateDrawNodeList();
        this.InternalAddon->UpdateCollisionNodeList(false);
    }
}
