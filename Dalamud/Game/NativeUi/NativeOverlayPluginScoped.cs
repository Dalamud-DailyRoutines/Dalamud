using System.Collections.Generic;

using Dalamud.IoC;
using Dalamud.IoC.Internal;
using Dalamud.Plugin.Services;
using Dalamud.Utility;

namespace Dalamud.Game.NativeUi;

[PluginInterface]
[ServiceManager.ScopedService]
#pragma warning disable SA1015
[ResolveVia<INativeOverlayProvider>]
#pragma warning restore SA1015
internal sealed class NativeOverlayPluginScoped : IInternalDisposableService, INativeOverlayProvider
{
    [ServiceManager.ServiceDependency]
    private readonly NativeOverlay nativeOverlayService = Service<NativeOverlay>.Get();

    [ServiceManager.ServiceDependency]
    private readonly Framework frameworkService = Service<Framework>.Get();

    private readonly Dictionary<int, HashSet<IOverlayNode>> attachedNodes = [];

    void IInternalDisposableService.DisposeService()
    {
        if (this.attachedNodes.Count == 0 || this.frameworkService.IsFrameworkUnloading)
        {
            this.attachedNodes.Clear();
            return;
        }

        if (this.frameworkService.IsInFrameworkUpdateThread)
        {
            this.DetachAllNodesOnMainThread();
            return;
        }

        _ = this.frameworkService.RunOnFrameworkThread(this.DetachAllNodesOnMainThread);
    }

    public unsafe void AddNode(IOverlayNode node, int depthLayer)
    {
        NativeOverlay.AssertValidDepthLayer(depthLayer);
        ThreadSafety.AssertMainThread();

        if (node.GetAsAtkResNode() is null)
            return;

        if (!this.attachedNodes.TryGetValue(depthLayer, out var nodes))
        {
            nodes = [];
            this.attachedNodes.Add(depthLayer, nodes);
        }

        if (!nodes.Add(node))
            return;

        this.nativeOverlayService.AddNode(node, depthLayer);
    }

    public void RemoveNode(IOverlayNode node, int depthLayer)
    {
        NativeOverlay.AssertValidDepthLayer(depthLayer);
        ThreadSafety.AssertMainThread();

        if (this.attachedNodes.TryGetValue(depthLayer, out var nodes) && nodes.Remove(node))
            this.nativeOverlayService.RemoveNode(node, depthLayer);
    }

    private void DetachAllNodesOnMainThread()
    {
        foreach (var (layer, nodeSet) in this.attachedNodes)
        {
            foreach (var node in nodeSet)
                this.nativeOverlayService.RemoveNode(node, layer);
        }

        this.attachedNodes.Clear();
    }
}
