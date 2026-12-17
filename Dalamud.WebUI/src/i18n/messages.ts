export interface UIMessages {
  app: {
    renderError: string;
    reload: string;
    routeNotFound: string;
  };
  shell: {
    controls: string;
    foldPanel: string;
    expandPanel: string;
    closeWindow: string;
    resizeHint: string;
  };
  console: {
    title: string;
    searchPlaceholder: string;
    highlightPlaceholder: string;
    minLevel: string;
    filters: string;
    uncaught: string;
    autoScroll: string;
    autoOpen: string;
    limitLabel: string;
    apply: string;
    clear: string;
    copySelected: string;
    copyAll: string;
    copyFile: string;
    openFile: string;
    addSource: string;
    allSources: string;
    removeSource: string;
    sourceRegexPlaceholder: string;
    jumpToLatest: string;
    commandPlaceholder: string;
    send: string;
    linesUnit: string;
    selectedCount: string;
    copiedNotice: string;
    emptyState: string;
    loadingRange: string;
    optionsTitle: string;
  };
  hub: {
    title: string;
    safeModeBanner: string;
    refresh: string;
    loadedPluginsLabel: string;
    gameVersionLabel: string;
    nav: {
      installed: string;
      discover: string;
      profiles: string;
      changelogs: string;
      settings: string;
      about: string;
    };
    installed: {
      searchPlaceholder: string;
      filterAll: string;
      filterEnabled: string;
      filterDisabled: string;
      filterUpdates: string;
      filterDev: string;
      filterFavorites: string;
      updateAll: string;
      empty: string;
      openUI: string;
      openConfig: string;
      update: string;
      reload: string;
      uninstall: string;
      confirmUninstall: string;
      deleteDevDll: string;
      confirmDeleteDevDll: string;
      disableBeforeDeleteDevDll: string;
      resetConfig: string;
      openDir: string;
      openConfigFile: string;
      favorite: string;
      pinned: string;
      testing: string;
      devTag: string;
      outdatedTag: string;
      bannedTag: string;
      enableAria: string;
      disableAria: string;
      enabledStatus: string;
      disabledStatus: string;
      internalNameLabel: string;
      repoLabel: string;
      tagsLabel: string;
      countSummary: string;
    };
    discover: {
      searchPlaceholder: string;
      hideInstalled: string;
      showUnsupported: string;
      install: string;
      installTesting: string;
      installedTag: string;
      unsupportedTag: string;
      empty: string;
      repoPage: string;
      downloads: string;
      updatedAt: string;
      authorPrefix: string;
      internalNameLabel: string;
      repoLabel: string;
      tagsLabel: string;
      countSummary: string;
      failedRepos: string;
      retry: string;
      loadingRepos: string;
      groupByRepo: string;
      showMore: string;
      unknownRepo: string;
    };
    changelogs: {
      searchPlaceholder: string;
      empty: string;
    };
    profiles: {
      enableTitle: string;
      enableDesc: string;
      enableBtn: string;
      createPlaceholder: string;
      createBtn: string;
      importBtn: string;
      importPlaceholder: string;
      importConfirm: string;
      importError: string;
      defaultBadge: string;
      pluginsCount: string;
      deleteBtn: string;
      confirmDeleteBtn: string;
      renameLabel: string;
      saveNameBtn: string;
      startupPolicyLabel: string;
      policyRemember: string;
      policyAlwaysEnable: string;
      policyAlwaysDisable: string;
      exportBtn: string;
      exported: string;
      cloneBtn: string;
      addPluginPlaceholder: string;
      addPluginBtn: string;
      removePluginBtn: string;
      emptyPlugins: string;
      notInstalledTag: string;
      multiActiveHint: string;
      defaultAlwaysActive: string;
    };
    settings: {
      searchPlaceholder: string;
      tabs: {
        general: string;
        look: string;
        plugins: string;
        dtr: string;
        experimental: string;
      };
      sections: {
        generalLangChat: string;
        generalStartup: string;
        generalDutyMarket: string;
        lookScaleMode: string;
        lookAutoHide: string;
        lookWindow: string;
        lookLegacyTools: string;
        pluginsUpdates: string;
        pluginsRepos: string;
        pluginsDev: string;
        expDebug: string;
        expRender: string;
      };
      reposActive: string;
      reposAvailable: string;
      repoStateSuccess: string;
      repoStateFail: string;
      repoStateLoading: string;
      retryRepo: string;
      removeRepo: string;
      removeDevPath: string;
      moveUp: string;
      moveDown: string;
      addRepoPlaceholder: string;
      addDevPathPlaceholder: string;
      addBtn: string;
      saveBtn: string;
      clearHidden: string;
      openStyleEditor: string;
      openNotificationPos: string;
      retryMcp: string;
      mcpRunning: string;
      mcpStopped: string;
      dtrEmpty: string;
      dtrDesc: string;
      noSearchResults: string;
      chatGroups: {
        common: string;
        social: string;
        linkshells: string;
        combat: string;
        system: string;
      };
      items: {
        chatChannelLabel: string;
        chatChannelDesc: string;
        chatChannelKeywords: string;
        waitForPluginsLabel: string;
        waitForPluginsDesc: string;
        waitForPluginsKeywords: string;
        languageLabel: string;
        languageKeywords: string;
        pluginWelcomeLabel: string;
        pluginWelcomeKeywords: string;
        dtrSpacingLabel: string;
        dtrSpacingKeywords: string;
        windowIsImmersive: string;
        isFocusManagementEnabled: string;
        enablePluginUiAdditionalOptions: string;
        enablePluginUiSoundEffects: string;
        allowSeasonalEvents: string;
        autoExitGamepadNavigation: string;
        autoUpdateLabel: string;
        autoUpdateOptions: string;
        manualUpdateLabel: string;
        notifyUpdatesLabel: string;
        rulesLabel: string;
        rulesDesc: string;
        ruleAlways: string;
        ruleNever: string;
        ruleAdd: string;
        ruleRemove: string;
        ruleSelect: string;
        presetRepos: string;
        selectDll: string;
        edit: string;
        cancel: string;
        operationFailed: string;
        welcomeMsgLabel: string;
        welcomeMsgKeywords: string;
        systemMenuLabel: string;
        systemMenuKeywords: string;
        dutyFlashLabel: string;
        dutyFlashKeywords: string;
        dutyChatLabel: string;
        dutyChatKeywords: string;
        marketUploadLabel: string;
        marketUploadDesc: string;
        marketUploadKeywords: string;
        themeKeywords: string;
        uiScaleLabel: string;
        uiScaleDesc: string;
        uiScaleReset: string;
        uiScaleKeywords: string;
        defaultFontLabel: string;
        defaultFontDesc: string;
        defaultFontSelect: string;
        defaultFontReset: string;
        defaultFontFallback: string;
        defaultFontKeywords: string;
        uiBackendLabel: string;
        uiBackendDesc: string;
        uiBackendKeywords: string;
        hideOnUiHideLabel: string;
        hideOnUiHideKeywords: string;
        hideOnCutsceneLabel: string;
        hideOnCutsceneKeywords: string;
        hideOnGposeLabel: string;
        hideOnGposeKeywords: string;
        multiMonitorLabel: string;
        multiMonitorDesc: string;
        multiMonitorKeywords: string;
        dockingLabel: string;
        dockingDesc: string;
        dockingKeywords: string;
        reduceMotionsLabel: string;
        reduceMotionsKeywords: string;
        showTsmLabel: string;
        showTsmKeywords: string;
        defaultInstalledLabel: string;
        defaultInstalledKeywords: string;
        gamepadNavLabel: string;
        gamepadNavKeywords: string;
        imeOpacityLabel: string;
        imeOpacityDesc: string;
        imeOpacityKeywords: string;
        useSoilLabel: string;
        useSoilDesc: string;
        useSoilKeywords: string;
        allowTestingLabel: string;
        allowTestingDesc: string;
        allowTestingKeywords: string;
        periodicUpdatesLabel: string;
        periodicUpdatesKeywords: string;
        updateDisabledLabel: string;
        updateDisabledKeywords: string;
        reposKeywords: string;
        devPathsKeywords: string;
        dtrSwapLabel: string;
        dtrSwapDesc: string;
        dtrSwapKeywords: string;
        devModeLabel: string;
        devModeDesc: string;
        devModeKeywords: string;
        mcpPortLabel: string;
        mcpPortDesc: string;
        mcpPortKeywords: string;
        blurStrengthLabel: string;
        blurStrengthDesc: string;
        blurStrengthKeywords: string;
        reshadeModeLabel: string;
        reshadeModeDesc: string;
        reshadeModeKeywords: string;
      };
      themeStudio: {
        title: string;
        subtitle: string;
        presets: {
          default: string;
          midnight: string;
          rose: string;
          emerald: string;
          light: string;
          custom: string;
        };
        accent: string;
        surfaceAcrylic: string;
        surfaceGaussian: string;
        textColor: string;
        borderColor: string;
        radiusPx: string;
        blurScale: string;
        syncToImGui: string;
        extractFromImGui: string;
        resetTheme: string;
        cssPanelBtn: string;
        cssPlaceholder: string;
        copyCss: string;
        applyCss: string;
        copied: string;
        invalidCss: string;
      };
    };
    about: {
      subtitle: string;
      dalamudVersion: string;
      branch: string;
      apiLevel: string;
      clientStructs: string;
      gameVersion: string;
      runtime: string;
      managedMemory: string;
      loadedPlugins: string;
      openConsole: string;
      openRepo: string;
      creditsOss: string;
      creditsLicense: string;
    };
  };
  error: {
    title: string;
    subtitle: string;
    countUnit: string;
    retry: string;
    reload: string;
    disable: string;
    copy: string;
    openLog: string;
    dismiss: string;
    dismissAll: string;
    stackTrace: string;
    empty: string;
  };
  devbar: {
    menus: {
      dalamud: string;
      draw: string;
      game: string;
      plugins: string;
      localization: string;
    };
    actions: {
      hideBar: string;
      openAtStartup: string;
      openLog: string;
      logLevel: string;
      syncLog: string;
      openData: string;
      openSettings: string;
      openComponentDemo: string;
      openColorsDemo: string;
      openSelfTest: string;
      openStyleEditor: string;
      openProfiler: string;
      openHitch: string;
      unloadDalamud: string;
      restartGame: string;
      killGame: string;
      crashMenu: string;
      addonLifecycle: string;
      agentLifecycle: string;
      monospaceTest: string;
      imguiDemo: string;
      implotDemo: string;
      imguiMetrics: string;
      clearFocus: string;
      exportStyle: string;
      showTelemetry: string;
      exDefault: string;
      exDebug: string;
      exNone: string;
      openPlugins: string;
      clearIconCache: string;
      openStats: string;
      printPlugins: string;
      scanDevPlugins: string;
      loadBanned: string;
      disableSafeMode: string;
      exportLoc: string;
      locFallback: string;
      locUi: string;
    };
    status: {
      uiHidden: string;
      safeMode: string;
      memory: string;
      vram: string;
      apiLevel: string;
      loadedPlugins: string;
    };
  };
  diagnostics: {
    title: string;
    tabs: {
      draw: string;
      framework: string;
      hooks: string;
      profiler: string;
      hitch: string;
      webview: string;
    };
    searchPlaceholder: string;
    enableDrawTracking: string;
    enableFrameworkTracking: string;
    showDalamudHooks: string;
    reset: string;
    totalLast: string;
    totalAvg: string;
    collectiveAvg: string;
    leakedStyles: string;
    leakedColors: string;
    leakedFonts: string;
    leakedDisableds: string;
    cols: {
      plugin: string;
      last: string;
      longest: string;
      average: string;
      leaks: string;
      method: string;
      detour: string;
      address: string;
      status: string;
      backend: string;
    };
    profiler: {
      empty: string;
      spanRange: string;
      entriesCount: string;
      mainThread: string;
      workerThread: string;
      duration: string;
      parent: string;
    };
    hitch: {
      desc: string;
      resetDefault: string;
      uiBuilder: string;
      uiBuilderDesc: string;
      frameworkUpdate: string;
      frameworkUpdateDesc: string;
      gameNetworkUp: string;
      gameNetworkUpDesc: string;
      gameNetworkDown: string;
      gameNetworkDownDesc: string;
    };
    webview: {
      searchPlaceholder: string;
      hostStatus: string;
      hostRunning: string;
      hostStopped: string;
      hostIdleCountdown: string;
      activeSurfaces: string;
      totalWindows: string;
      runGC: string;
      reclaimBtn: string;
      gcPolicyHint: string;
      stateVisible: string;
      stateHidden: string;
      stateClosing: string;
      stateDormant: string;
      cols: {
        window: string;
        state: string;
        size: string;
        frames: string;
        copyMs: string;
        action: string;
      };
    };
    emptyRows: string;
    trackingOffHint: string;
  };
  titlemenu: {
    badgeTitle: string;
    loadedLabel: string;
    openHub: string;
    openSettings: string;
    openLog: string;
    openDiagnostics: string;
    entriesTitle: string;
    noEntries: string;
  };
}

export const MESSAGES: UIMessages = {
  app: {
    renderError: '界面渲染异常',
    reload: '重新加载',
    routeNotFound: '当前版本暂不支持此页面路由',
  },
  shell: {
    controls: '工具栏',
    foldPanel: '折叠内容区',
    expandPanel: '展开内容区',
    closeWindow: '关闭窗口',
    resizeHint: '拖拽右下角调整大小',
  },
  console: {
    title: 'Dalamud 控制台',
    searchPlaceholder: '过滤正则 / 来源...',
    highlightPlaceholder: '高亮正则...',
    minLevel: '最低级别',
    filters: '来源过滤',
    uncaught: '未捕获异常',
    autoScroll: '自动滚底',
    autoOpen: '启动时打开',
    limitLabel: '缓冲行数上限',
    apply: '应用',
    clear: '清空',
    copySelected: '复制选中',
    copyAll: '复制全部',
    copyFile: '复制日志文件',
    openFile: '打开日志目录',
    addSource: '添加来源',
    allSources: '选择日志来源',
    removeSource: '移除',
    sourceRegexPlaceholder: '该来源的正则过滤...',
    jumpToLatest: '回到底部',
    commandPlaceholder: '输入控制台指令 (Tab 补全，↑/↓ 历史)...',
    send: '发送',
    linesUnit: '行',
    selectedCount: '已选',
    copiedNotice: '已复制到剪贴板',
    emptyState: '暂无符合当前条件的日志记录。',
    loadingRange: '正在加载日志片段...',
    optionsTitle: '控制台设置',
  },
  hub: {
    title: 'Dalamud',
    safeModeBanner: '安全模式已启用，插件加载与安装已暂停。',
    refresh: '刷新',
    loadedPluginsLabel: '已启用插件',
    gameVersionLabel: '游戏版本',
    nav: {
      installed: '已安装',
      discover: '探索插件',
      profiles: '插件合集',
      changelogs: '更新日志',
      settings: '设置',
      about: '关于',
    },
    installed: {
      searchPlaceholder: '搜索已安装插件 / 作者 / 标签...',
      filterAll: '全部',
      filterEnabled: '已启用',
      filterDisabled: '已禁用',
      filterUpdates: '可更新',
      filterDev: '本地开发',
      filterFavorites: '已收藏',
      updateAll: '全部更新',
      empty: '没有符合筛选条件的已安装插件。',
      openUI: '打开界面',
      openConfig: '设置',
      update: '更新',
      reload: '重载',
      uninstall: '卸载',
      confirmUninstall: '确认卸载',
      deleteDevDll: '删除 DLL',
      confirmDeleteDevDll: '确认删除 DLL',
      disableBeforeDeleteDevDll: '请先禁用再删除 DLL',
      resetConfig: '重置配置',
      openDir: '打开目录',
      openConfigFile: '配置文件',
      favorite: '收藏',
      pinned: '置顶',
      testing: '测试版',
      devTag: '开发版',
      outdatedTag: 'API 过期',
      bannedTag: '已封禁',
      enableAria: '启用',
      disableAria: '禁用',
      enabledStatus: '已启用',
      disabledStatus: '已禁用',
      internalNameLabel: '内部名称',
      repoLabel: '来源仓库',
      tagsLabel: '标签',
      countSummary: '共{count}个插件',
    },
    discover: {
      searchPlaceholder: '搜索可用插件、作者、简介或标签...',
      hideInstalled: '隐藏已安装',
      showUnsupported: '显示不兼容',
      install: '安装',
      installTesting: '安装测试版',
      installedTag: '已安装',
      unsupportedTag: '不兼容',
      empty: '没有找到匹配的插件。',
      repoPage: '项目主页',
      downloads: '次下载',
      updatedAt: '更新于',
      authorPrefix: '作者',
      internalNameLabel: '内部名称',
      repoLabel: '来源仓库',
      tagsLabel: '标签',
      countSummary: '共{count}个插件',
      failedRepos: '个仓库拉取失败',
      retry: '重试',
      loadingRepos: '正在加载插件仓库目录...',
      groupByRepo: '按仓库分组',
      showMore: '展开更多',
      unknownRepo: '未知仓库',
    },
    changelogs: {
      searchPlaceholder: '搜索更新日志或插件名称...',
      empty: '暂无匹配的插件更新日志。',
    },
    profiles: {
      enableTitle: '插件合集',
      enableDesc: '将多个插件分组管理，支持按角色自动切换或通过聊天指令一键启用。',
      enableBtn: '启用插件合集',
      createPlaceholder: '新合集名称...',
      createBtn: '新建合集',
      importBtn: '导入分享串',
      importPlaceholder: '粘贴合集分享字符串...',
      importConfirm: '导入',
      importError: '无效的合集分享字符串，请检查内容后重试。',
      defaultBadge: '默认',
      pluginsCount: '个插件',
      deleteBtn: '删除',
      confirmDeleteBtn: '确认删除',
      renameLabel: '合集名称',
      saveNameBtn: '重命名',
      startupPolicyLabel: '启动行为',
      policyRemember: '记住上次状态',
      policyAlwaysEnable: '启动时始终启用',
      policyAlwaysDisable: '启动时始终禁用',
      exportBtn: '复制分享串',
      exported: '已复制',
      cloneBtn: '克隆副本',
      addPluginPlaceholder: '选择要加入合集的插件...',
      addPluginBtn: '添加插件',
      removePluginBtn: '移出合集',
      emptyPlugins: '当前合集尚未包含任何插件。',
      notInstalledTag: '未安装',
      multiActiveHint: '多个合集可同时开启；未归入自定义合集的插件由默认合集常驻管理。',
      defaultAlwaysActive: '常驻启用',
    },
    settings: {
      searchPlaceholder: '全局搜索设置项...',
      tabs: {
        general: '常规',
        look: '外观与交互',
        plugins: '插件与仓库',
        dtr: '基本信息栏',
        experimental: '实验性',
      },
      sections: {
        generalLangChat: '聊天频道',
        generalStartup: '启动与系统集成',
        generalDutyMarket: '副本通知与市场板',
        lookScaleMode: '缩放与界面模式',
        lookAutoHide: '自动隐藏条件',
        lookWindow: '窗口、输入法与交互',
        lookLegacyTools: '经典工具',
        pluginsUpdates: '更新与频道',
        pluginsRepos: '自定义插件仓库',
        pluginsDev: '本地开发插件路径',
        expDebug: '开发者与调试',
        expRender: '渲染与后处理',
      },
      reposActive: '已启用',
      reposAvailable: '可用',
      repoStateSuccess: '正常',
      repoStateFail: '拉取失败',
      repoStateLoading: '加载中',
      retryRepo: '重试',
      removeRepo: '移除仓库',
      removeDevPath: '移除路径',
      moveUp: '上移',
      moveDown: '下移',
      addRepoPlaceholder: '输入插件库 JSON 地址...',
      addDevPathPlaceholder: '输入本地插件 DLL 的绝对路径...',
      addBtn: '添加',
      saveBtn: '保存',
      clearHidden: '清除已隐藏插件列表',
      openStyleEditor: '打开 ImGui 样式编辑器',
      openNotificationPos: '调整通知弹窗位置',
      retryMcp: '重试启动 MCP 服务',
      mcpRunning: '运行中',
      mcpStopped: '已停止',
      dtrEmpty: '当前尚未注册任何基本信息栏条目。',
      dtrDesc: '调整游戏内“基本信息”栏中各插件条目的显示状态与排列顺序。',
      noSearchResults: '没有匹配的设置项。',
      chatGroups: {
        common: '常用',
        social: '聊天频道',
        linkshells: '通讯贝 / 跨服贝',
        combat: '战斗与拾取',
        system: '系统与活动',
      },
      items: {
        chatChannelLabel: 'Dalamud 聊天频道',
        chatChannelDesc: '指定 Dalamud 系统提示与通知输出的默认游戏内聊天频道。',
        chatChannelKeywords: 'Dalamud 聊天频道 Chat',
        waitForPluginsLabel: '游戏加载前等待插件',
        waitForPluginsDesc: '启动游戏进入标题画面前先等待所有已启用插件完成初始化。',
        waitForPluginsKeywords: '游戏加载前等待插件 wait',
        languageLabel: '界面语言',
        languageKeywords: '界面语言 language 语言设置',
        pluginWelcomeLabel: '在欢迎消息中列出已加载插件',
        pluginWelcomeKeywords: '欢迎消息 已加载插件 列表',
        dtrSpacingLabel: '基本信息栏条目间距',
        dtrSpacingKeywords: '基本信息栏 间距 DTR spacing',
        windowIsImmersive: '标题栏跟随 Windows 深浅色模式',
        isFocusManagementEnabled: '按 Esc 逐个关闭聚焦的插件窗口',
        enablePluginUiAdditionalOptions: '显示插件窗口的附加选项',
        enablePluginUiSoundEffects: '启用插件窗口音效',
        allowSeasonalEvents: '允许节日活动',
        autoExitGamepadNavigation: '关闭最后一个窗口时退出手柄导航',
        autoUpdateLabel: '启动时检查插件更新',
        autoUpdateOptions: '不自动检查更新|仅通知新更新|自动更新所有插件',
        manualUpdateLabel: '手动更新时同时更新已禁用的插件',
        notifyUpdatesLabel: '在聊天栏显示可用更新通知',
        rulesLabel: '单个插件的自动更新规则',
        rulesDesc: '单个插件的规则优先于全局设置。',
        ruleAlways: '总是更新',
        ruleNever: '从不更新',
        ruleAdd: '添加规则',
        ruleRemove: '删除规则',
        ruleSelect: '选择插件',
        presetRepos: '补充缺失的预置仓库',
        selectDll: '选择本地 DLL',
        edit: '编辑',
        cancel: '取消',
        operationFailed: '操作失败，请检查输入后重试。',
        welcomeMsgLabel: '发送 Dalamud 欢迎消息',
        welcomeMsgKeywords: '欢迎消息 welcome',
        systemMenuLabel: '在系统菜单中添加 Dalamud 条目',
        systemMenuKeywords: '系统菜单添加 Dalamud',
        dutyFlashLabel: '匹配成功时闪烁任务栏图标',
        dutyFlashKeywords: '匹配成功任务栏闪烁 taskbar',
        dutyChatLabel: '进入副本时发送聊天栏消息',
        dutyChatKeywords: '进入副本聊天消息 duty',
        marketUploadLabel: '匿名上传市场板数据 (Universalis)',
        marketUploadDesc: '浏览游戏内市场板时自动匿名上报物价数据至 Universalis。',
        marketUploadKeywords: '匿名上传市场数据 Universalis',
        themeKeywords: '主题 颜色 圆角 模糊 theme accent css imgui',
        uiScaleLabel: '全局界面与字体缩放比例',
        uiScaleDesc: '同时作用于 ImGui 与 WebUI，支持拖动滑块或直接输入精确百分比。',
        uiScaleReset: '重置为 100%',
        uiScaleKeywords: '全局字体缩放 scale',
        defaultFontLabel: '默认字体',
        defaultFontDesc: '选择系统或游戏内置字体，同时应用于 ImGui 与 WebUI 界面。',
        defaultFontSelect: '选择字体',
        defaultFontReset: '重置字体',
        defaultFontFallback: '系统默认字体',
        defaultFontKeywords: '默认字体 字体 选择字体 font',
        uiBackendLabel: '内置界面模式',
        uiBackendDesc: '切换 Dalamud 内置窗口的渲染方式，也可在聊天栏使用命令切换。',
        uiBackendKeywords: '内置界面模式 经典 ImGui WebUI legacy',
        hideOnUiHideLabel: '游戏界面隐藏时隐藏插件界面',
        hideOnUiHideKeywords: '界面隐藏时隐藏插件界面 UI hide',
        hideOnCutsceneLabel: '过场动画期间隐藏插件界面',
        hideOnCutsceneKeywords: '过场动画隐藏插件界面 cutscene',
        hideOnGposeLabel: '集体动作模式下隐藏插件界面',
        hideOnGposeKeywords: '集体动作 GPose 隐藏拍照 插件界面',
        multiMonitorLabel: '启用多显示器窗口拖拽',
        multiMonitorDesc: '允许将 ImGui 插件窗口拖出游戏主窗口范围至其他显示器。',
        multiMonitorKeywords: '多显示器视口 multi-monitor',
        dockingLabel: '启用 ImGui 窗口停靠',
        dockingDesc: '允许将多个 ImGui 窗口吸附合并到同一停靠区域内。',
        dockingKeywords: '窗口停靠合并 docking',
        reduceMotionsLabel: '减少界面动效',
        reduceMotionsKeywords: '减少动效 motion',
        showTsmLabel: '显示标题界面悬浮菜单',
        showTsmKeywords: '标题界面菜单 TSM',
        defaultInstalledLabel: '默认打开“已安装插件”页',
        defaultInstalledKeywords: '默认打开已安装',
        gamepadNavLabel: '使用手柄控制插件界面',
        gamepadNavKeywords: '手柄控制插件 gamepad',
        imeOpacityLabel: 'CJK 输入法指示器透明度',
        imeOpacityDesc: '调整游戏内中文/日文/韩文输入法状态浮窗的不透明度。',
        imeOpacityKeywords: '输入法状态指示器 IME',
        useSoilLabel: '优先使用插件库分类',
        useSoilDesc: '启用基于仓库源的插件分类与展示逻辑。',
        useSoilKeywords: '使用库分类 Soil',
        allowTestingLabel: '允许接收选定插件的测试版本',
        allowTestingDesc: '开启后可在插件详情中为单个插件单独选择安装测试版。',
        allowTestingKeywords: '接收测试版本 testing',
        periodicUpdatesLabel: '定时后台检查插件更新',
        periodicUpdatesKeywords: '定时检查更新',
        updateDisabledLabel: '更新已禁用的插件',
        updateDisabledKeywords: '自动更新禁用插件',
        reposKeywords: '自定义插件仓库 repo',
        devPathsKeywords: '本地开发插件路径 dev',
        dtrSwapLabel: '反转“基本信息”栏排列方向',
        dtrSwapDesc: '切换游戏内基本信息栏条目的左右扩展排列顺序。',
        dtrSwapKeywords: '翻转信息栏顺序 DTR',
        devModeLabel: '开发者模式（需重启）',
        devModeDesc: '开启后解锁开发者菜单栏、性能分析与插件热重载等工具。',
        devModeKeywords: '开发者模式 devMode',
        mcpPortLabel: 'MCP 调试服务器端口',
        mcpPortDesc: '设置本地 MCP 服务监听端口（填 0 表示禁用），保存后立即生效。',
        mcpPortKeywords: 'MCP 调试服务器端口',
        blurStrengthLabel: '窗口毛玻璃效果强度系数',
        blurStrengthDesc: '调整窗口背景模糊渲染强度，0 表示关闭背景模糊。',
        blurStrengthKeywords: '毛玻璃效果强度 blur',
        reshadeModeLabel: 'ReShade 处理模式（重启生效）',
        reshadeModeDesc: '控制 Dalamud 界面与 ReShade 后处理滤镜的叠加渲染顺序。',
        reshadeModeKeywords: 'ReShade 处理模式',
      },
      themeStudio: {
        title: 'WebUI 主题与 CSS 令牌',
        subtitle: '基于 CSS 主题变量，自动同步至全部内置与插件界面',
        presets: {
          default: '默认蓝',
          midnight: '午夜紫',
          rose: '蔷薇粉',
          emerald: '翠玉绿',
          light: '极简浅色',
          custom: '自定义',
        },
        accent: '强调色',
        surfaceAcrylic: '主面板透明色',
        surfaceGaussian: '次面板透明色',
        textColor: '正文颜色',
        borderColor: '边框高光',
        radiusPx: '窗口圆角',
        blurScale: '模糊倍率',
        syncToImGui: '将 WebUI 主题同步至 ImGui 主题',
        extractFromImGui: '从当前 ImGui 导入',
        resetTheme: '恢复默认主题',
        cssPanelBtn: 'CSS / JSON 导入导出',
        cssPlaceholder: '粘贴 :root { --ui-accent: ... } 或 JSON...',
        copyCss: '复制 CSS',
        applyCss: '应用片段',
        copied: '已复制',
        invalidCss: '未识别到有效的 --ui-* 变量或 JSON',
      },
    },
    about: {
      subtitle: 'FFXIV 插件框架',
      dalamudVersion: 'Dalamud',
      branch: '代码分支',
      apiLevel: 'API 版本',
      clientStructs: 'FFXIVClientStructs',
      gameVersion: '游戏版本',
      runtime: '.NET 运行时',
      managedMemory: '托管内存',
      loadedPlugins: '已启用插件',
      openConsole: '打开控制台',
      openRepo: 'GitHub 仓库',
      creditsOss: '开源项目与依赖',
      creditsLicense: '许可协议：GNU AGPL v3+',
    },
  },
  error: {
    title: '插件异常',
    subtitle: '窗口绘制过程中发生未捕获异常，可尝试重新渲染、重载或禁用对应插件。',
    countUnit: '次',
    retry: '重新渲染',
    reload: '重载插件',
    disable: '禁用插件',
    copy: '复制详情',
    openLog: '打开日志',
    dismiss: '关闭此项',
    dismissAll: '全部关闭',
    stackTrace: '异常堆栈',
    empty: '当前没有未处理的渲染异常。',
  },
  devbar: {
    menus: {
      dalamud: 'Dalamud',
      draw: '绘制',
      game: '游戏',
      plugins: '插件',
      localization: '本地化',
    },
    actions: {
      hideBar: '隐藏开发菜单栏',
      openAtStartup: '在游戏启动时显示开发菜单栏',
      openLog: 'Dalamud 控制台',
      logLevel: '日志播报等级',
      syncLog: '以同步方式输出日志',
      openData: '数据',
      openSettings: '设置',
      openComponentDemo: '预设 ImGui 组件',
      openColorsDemo: '预设颜色预览',
      openSelfTest: '自检',
      openStyleEditor: '样式编辑器',
      openProfiler: '性能分析器',
      openHitch: '卡顿警告设置',
      unloadDalamud: '卸载 Dalamud',
      restartGame: '重启游戏',
      killGame: '关闭游戏',
      crashMenu: '崩溃游戏（打开本地调试菜单）…',
      addonLifecycle: '启用 Addon Lifecycle',
      agentLifecycle: '启用 Agent Lifecycle',
      monospaceTest: '测试窗口使用等宽字体',
      imguiDemo: 'ImGui 示例窗口',
      implotDemo: 'ImPlot 示例窗口',
      imguiMetrics: 'ImGui 绘制指标',
      clearFocus: '清除窗口焦点',
      exportStyle: '导出样式到日志',
      showTelemetry: '显示遥测信息',
      exDefault: '游戏默认异常处理器',
      exDebug: '游戏调试异常处理器',
      exNone: '禁用游戏内置异常处理器',
      openPlugins: '插件',
      clearIconCache: '清除图标缓存',
      openStats: '插件耗时统计',
      printPlugins: '打印插件列表到日志',
      scanDevPlugins: '扫描开发版插件',
      loadBanned: '加载黑名单插件',
      disableSafeMode: '退出安全模式',
      exportLoc: '导出本地化文本',
      locFallback: '备用语言',
      locUi: '跟随系统界面语言',
    },
    status: {
      uiHidden: '界面已隐藏',
      safeMode: '安全模式',
      memory: '内存',
      vram: '显存',
      apiLevel: 'API 等级',
      loadedPlugins: '已加载插件',
    },
  },
  diagnostics: {
    title: 'Dalamud 诊断',
    tabs: {
      draw: '绘制耗时',
      framework: '主循环耗时',
      hooks: '钩子列表',
      profiler: '性能分析器',
      hitch: '卡顿阈值',
      webview: '网页视图',
    },
    searchPlaceholder: '搜索插件、方法或钩子...',
    enableDrawTracking: '启用绘制耗时采样',
    enableFrameworkTracking: '启用主循环更新采样',
    showDalamudHooks: '显示 Dalamud 内部钩子',
    reset: '重置统计',
    totalLast: '末帧总耗时',
    totalAvg: '平均总耗时',
    collectiveAvg: '单项均值',
    leakedStyles: '样式泄漏',
    leakedColors: '颜色泄漏',
    leakedFonts: '字体泄漏',
    leakedDisableds: '禁用栈泄漏',
    cols: {
      plugin: '插件',
      last: '最近',
      longest: '峰值',
      average: '平均',
      leaks: '泄漏栈',
      method: '方法 / 委托',
      detour: '拦截函数',
      address: '内存地址',
      status: '状态',
      backend: '后端',
    },
    profiler: {
      empty: '暂无启动阶段计时记录。',
      spanRange: '时间跨度',
      entriesCount: '计时区间',
      mainThread: '主线程',
      workerThread: '后台线程',
      duration: '耗时',
      parent: '父节点',
    },
    hitch: {
      desc: '配置主线程与网络包处理的卡顿警告阈值（毫秒），超过阈值将在日志中记录诊断信息。支持拖动滑块或直接输入精确数值。',
      resetDefault: '重置为 50 ms',
      uiBuilder: '界面绘制阈值',
      uiBuilderDesc: '单帧插件界面绘制耗时超过此值时记录警告。',
      frameworkUpdate: '主循环更新阈值',
      frameworkUpdateDesc: '单帧游戏主循环回调耗时超过此值时记录警告。',
      gameNetworkUp: '上行网络处理阈值',
      gameNetworkUpDesc: '客户端发送网络包钩子处理耗时超过此值时记录警告。',
      gameNetworkDown: '下行网络处理阈值',
      gameNetworkDownDesc: '客户端接收网络包钩子处理耗时超过此值时记录警告。',
    },
    webview: {
      searchPlaceholder: '搜索 WebView 窗口名称...',
      hostStatus: 'CEF 宿主状态',
      hostRunning: '运行中',
      hostStopped: '已休眠',
      hostIdleCountdown: '空闲回收',
      activeSurfaces: '活跃表面',
      totalWindows: '已注册窗口',
      runGC: '立即回收闲置',
      reclaimBtn: '回收',
      gcPolicyHint:
        '关闭窗口后 {surfaceSec} 秒自动回收表面，归零 {hostSec} 秒后关闭宿主；设为后台常驻的开启窗口不参与回收。',
      stateVisible: '显示中',
      stateHidden: '后台常驻',
      stateClosing: '待回收',
      stateDormant: '已休眠',
      cols: {
        window: '窗口',
        state: '状态',
        size: '尺寸',
        frames: '捕获帧数',
        copyMs: '采集耗时',
        action: '操作',
      },
    },
    emptyRows: '暂无符合条件的诊断数据。',
    trackingOffHint: '请先打开上方的采样开关以收集实时耗时数据。',
  },
  titlemenu: {
    badgeTitle: 'Dalamud',
    loadedLabel: '个已加载插件',
    openHub: '插件',
    openSettings: '设置',
    openLog: '控制台',
    openDiagnostics: '诊断',
    entriesTitle: '标题栏扩展入口',
    noEntries: '暂无其他插件注册标题栏入口。',
  },
};
