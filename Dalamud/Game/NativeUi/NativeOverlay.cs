using System.Collections.Generic;
using System.IO;
using System.Reflection;

using Dalamud.Data;
using Dalamud.Game.Addon.Lifecycle;
using Dalamud.Game.Addon.Lifecycle.AddonArgTypes;
using Dalamud.Game.Text.Evaluator;
using Dalamud.Interface.Textures.Internal;
using Dalamud.Internal.AddonToolkit;
using Dalamud.Internal.AddonToolkit.Internal.Services;
using Dalamud.IoC.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Services;
using Dalamud.Utility;

using FFXIVClientStructs.FFXIV.Client.UI;
using FFXIVClientStructs.FFXIV.Component.GUI;

namespace Dalamud.Game.NativeUi;

[ServiceManager.EarlyLoadedService]
internal sealed unsafe class NativeOverlay : IInternalDisposableService, INativeOverlayProvider
{
    private static readonly ModuleLog Log = ModuleLog.Create<NativeOverlay>();

    [ServiceManager.ServiceDependency]
    private readonly AddonLifecycle addonLifecycle = Service<AddonLifecycle>.Get();

    [ServiceManager.ServiceDependency]
    private readonly Framework frameworkService = Service<Framework>.Get();

    [ServiceManager.ServiceDependency]
    private readonly Dalamud dalamud = Service<Dalamud>.Get();

    // 构造函数会同步等待以下服务，必须声明为依赖，否则服务加载可能永久卡住。
    [ServiceManager.ServiceDependency]
    private readonly TargetSigScanner sigScanner = Service<TargetSigScanner>.Get();

    [ServiceManager.ServiceDependency]
    private readonly DataManager dataManager = Service<DataManager>.Get();

    [ServiceManager.ServiceDependency]
    private readonly TextureManager textureManager = Service<TextureManager>.Get();

    [ServiceManager.ServiceDependency]
    private readonly SeStringEvaluator seStringEvaluator = Service<SeStringEvaluator>.Get();

    private readonly Dictionary<int, OverlayAddon>       overlayAddons = [];
    private readonly AddonLifecycleEventListener         nameplateSetupListener;
    private readonly AddonLifecycleEventListener         nameplateFinalizeListener;
    private readonly AddonLifecyclePluginScoped          atkAddonLifecycle;
    private readonly DalamudInternalGameInteropProvider  atkGameInterop;

    private bool isHudReady;
    private bool isDisposing;

    [ServiceManager.ServiceConstructor]
    private NativeOverlay()
    {
        this.atkAddonLifecycle = new AddonLifecyclePluginScoped();
        this.atkGameInterop    = new DalamudInternalGameInteropProvider(this.sigScanner);

        this.InitializeAddonToolkit();

        this.nameplateSetupListener    = new AddonLifecycleEventListener(AddonEvent.PostSetup,   NAMEPLATE_ADDON_NAME, this.OnNameplateSetup);
        this.nameplateFinalizeListener = new AddonLifecycleEventListener(AddonEvent.PreFinalize, NAMEPLATE_ADDON_NAME, this.OnNameplateFinalize);

        this.addonLifecycle.RegisterListener(this.nameplateSetupListener);
        this.addonLifecycle.RegisterListener(this.nameplateFinalizeListener);

        this.isHudReady = CheckNameplateReady();
    }

    void IInternalDisposableService.DisposeService()
    {
        this.isDisposing = true;
        this.isHudReady  = false;

        this.addonLifecycle.UnregisterListener(this.nameplateSetupListener);
        this.addonLifecycle.UnregisterListener(this.nameplateFinalizeListener);

        if (!this.frameworkService.IsFrameworkUnloading)
        {
            if (this.frameworkService.IsInFrameworkUpdateThread)
                this.DisposeOverlaysOnMainThread();
            else
                _ = this.frameworkService.RunOnFrameworkThread(this.DisposeOverlaysOnMainThread);
        }

        _ = AddonToolkitLibrary.DisposeAsync();
        ((IInternalDisposableService)this.atkAddonLifecycle).DisposeService();
        this.atkGameInterop.Dispose();
    }

    public void AddNode(IOverlayNode node, int depthLayer)
    {
        AssertValidDepthLayer(depthLayer);
        ThreadSafety.AssertMainThread();

        if (this.isDisposing || node.GetAsAtkResNode() is null)
            return;

        if (!this.overlayAddons.TryGetValue(depthLayer, out var addon))
        {
            addon = new OverlayAddon(depthLayer);
            this.overlayAddons.Add(depthLayer, addon);
        }

        addon.AttachNode(node);

        if (this.isHudReady || CheckNameplateReady())
        {
            this.isHudReady = true;
            this.EnsureAddonOpened(addon);
        }
    }

    public void RemoveNode(IOverlayNode node, int depthLayer)
    {
        AssertValidDepthLayer(depthLayer);
        ThreadSafety.AssertMainThread();

        if (this.overlayAddons.TryGetValue(depthLayer, out var addon))
            addon.DetachNode(node);
    }

    internal static void AssertValidDepthLayer(int depthLayer)
    {
        if (depthLayer is < 0 or >= DEPTH_LAYER_COUNT)
            throw new ArgumentOutOfRangeException(nameof(depthLayer), "Attempted to use an invalid depth layer value for INativeOverlayProvider Service.");
    }

    private void InitializeAddonToolkit()
    {
        var services    = CreateInternalAtkServices(this.atkAddonLifecycle, this.atkGameInterop);
        var baseDir     = Path.GetDirectoryName(this.dalamud.StartInfo.ConfigurationPath) ?? this.dalamud.StartInfo.WorkingDirectory ?? AppContext.BaseDirectory;
        var configDir   = new DirectoryInfo(Path.Combine(baseDir, "NativeUi"));
        var environment = new DalamudAtkEnvironment(configDir);

        _ = AddonToolkitLibrary.InitInternalAsync(services, environment);
    }

    private void OnNameplateSetup(AddonEvent type, AddonArgs args)
    {
        if (this.isDisposing)
            return;

        this.isHudReady = true;

        foreach (var (_, addon) in this.overlayAddons)
        {
            if (addon.HasNodes)
                this.EnsureAddonOpened(addon);
        }
    }

    private void OnNameplateFinalize(AddonEvent type, AddonArgs args)
    {
        this.isHudReady = false;

        foreach (var (_, addon) in this.overlayAddons)
        {
            if (addon.IsOpen)
                addon.Close();
        }
    }

    private void EnsureAddonOpened(OverlayAddon addon)
    {
        if (addon.IsOpen)
            return;

        var stage = AtkStage.Instance();
        if (stage is not null)
            addon.Size = stage->ScreenSize;

        addon.Open();
    }

    private void DisposeOverlaysOnMainThread()
    {
        foreach (var (_, addon) in this.overlayAddons)
        {
            try
            {
                addon.Close();
                _ = addon.DisposeAsync();
            }
            catch (Exception e)
            {
                Log.Error(e, "Failed to dispose overlay addon {Name}", addon.InternalName);
            }
        }

        this.overlayAddons.Clear();
    }

    private static bool CheckNameplateReady()
    {
        var unitManager = RaptureAtkUnitManager.Instance();
        if (unitManager is null)
            return false;

        var nameplate = unitManager->GetAddonByName(NAMEPLATE_ADDON_NAME);
        return nameplate is not null && nameplate->IsReady;
    }

    private DalamudServices CreateInternalAtkServices
    (
        IAddonLifecycle      addonLifecycle,
        IGameInteropProvider gameInterop
    )
    {
        var services = new DalamudServices();
        var type     = typeof(DalamudServices);
        const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public;

        type.GetProperty(nameof(DalamudServices.Framework),         flags)!.SetValue(services, this.frameworkService);
        type.GetProperty(nameof(DalamudServices.AddonLifecycle),    flags)!.SetValue(services, addonLifecycle);
        type.GetProperty(nameof(DalamudServices.GameInterop),       flags)!.SetValue(services, gameInterop);
        type.GetProperty(nameof(DalamudServices.DataManager),       flags)!.SetValue(services, this.dataManager);
        type.GetProperty(nameof(DalamudServices.TextureProvider),   flags)!.SetValue(services, this.textureManager);
        type.GetProperty(nameof(DalamudServices.SeStringEvaluator), flags)!.SetValue(services, this.seStringEvaluator);
        type.GetProperty(nameof(DalamudServices.Log),               flags)!.SetValue(services, new DalamudInternalPluginLog());

        return services;
    }

    #region 常量

    private const int    DEPTH_LAYER_COUNT    = 13;
    private const string NAMEPLATE_ADDON_NAME = "NamePlate";

    #endregion
}
