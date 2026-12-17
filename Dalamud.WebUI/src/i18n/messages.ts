export type UiLocale = 'zh' | 'en';

export interface UiMessages {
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
      openUi: string;
      openConfig: string;
      update: string;
      reload: string;
      uninstall: string;
      confirmUninstall: string;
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
    };
    discover: {
      searchPlaceholder: string;
      hideInstalled: string;
      showUnsupported: string;
      sortDownloads: string;
      sortUpdated: string;
      sortName: string;
      install: string;
      installTesting: string;
      installedTag: string;
      unsupportedTag: string;
      empty: string;
      repoPage: string;
      downloads: string;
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
      languageDefault: string;
      reposActive: string;
      reposAvailable: string;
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
      mcpStopped: string;
      noSearchResults: string;
      chatGroups: {
        common: string;
        social: string;
        linkshells: string;
        combat: string;
        system: string;
      };
      items: {
        languageLabel: string;
        languageKeywords: string;
        chatChannelLabel: string;
        chatChannelKeywords: string;
        waitForPluginsLabel: string;
        waitForPluginsKeywords: string;
        welcomeMsgLabel: string;
        welcomeMsgKeywords: string;
        systemMenuLabel: string;
        systemMenuKeywords: string;
        dutyFlashLabel: string;
        dutyFlashKeywords: string;
        dutyChatLabel: string;
        dutyChatKeywords: string;
        marketUploadLabel: string;
        marketUploadKeywords: string;
        themeKeywords: string;
        uiScaleLabel: string;
        uiScaleReset: string;
        uiScaleKeywords: string;
        uiBackendLabel: string;
        uiBackendKeywords: string;
        hideOnUiHideLabel: string;
        hideOnUiHideKeywords: string;
        hideOnCutsceneLabel: string;
        hideOnCutsceneKeywords: string;
        hideOnGposeLabel: string;
        hideOnGposeKeywords: string;
        multiMonitorLabel: string;
        multiMonitorKeywords: string;
        dockingLabel: string;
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
        imeOpacityKeywords: string;
        useSoilLabel: string;
        useSoilKeywords: string;
        allowTestingLabel: string;
        allowTestingKeywords: string;
        periodicUpdatesLabel: string;
        periodicUpdatesKeywords: string;
        updateDisabledLabel: string;
        updateDisabledKeywords: string;
        reposKeywords: string;
        devPathsKeywords: string;
        dtrSwapLabel: string;
        dtrSwapKeywords: string;
        devModeLabel: string;
        devModeKeywords: string;
        mcpPortLabel: string;
        mcpPortKeywords: string;
        blurStrengthLabel: string;
        blurStrengthKeywords: string;
        reshadeModeLabel: string;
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
      uiBuilder: string;
      frameworkUpdate: string;
      gameNetworkUp: string;
      gameNetworkDown: string;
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

const ZH: UiMessages = {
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
    title: 'Dalamud Console',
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
      openUi: '打开界面',
      openConfig: '设置',
      update: '更新',
      reload: '重载',
      uninstall: '卸载',
      confirmUninstall: '确认卸载',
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
    },
    discover: {
      searchPlaceholder: '搜索可用插件、作者、简介或标签...',
      hideInstalled: '隐藏已安装',
      showUnsupported: '显示不兼容',
      sortDownloads: '下载量',
      sortUpdated: '最近更新',
      sortName: '名称',
      install: '安装',
      installTesting: '安装测试版',
      installedTag: '已安装',
      unsupportedTag: '不兼容',
      empty: '没有找到匹配的插件。',
      repoPage: '项目主页',
      downloads: '下载',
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
      enableTitle: '插件合集（试验性）',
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
      multiActiveHint: '多个合集可同时开启；未归入自定义合集的插件由 DEFAULT 常驻管理。',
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
        generalLangChat: '语言与聊天',
        generalStartup: '启动与系统集成',
        generalDutyMarket: '副本通知与市场板',
        lookScaleMode: '缩放与界面模式',
        lookAutoHide: '自动隐藏条件',
        lookWindow: '窗口、输入法与交互',
        lookLegacyTools: '经典工具',
        pluginsUpdates: '更新与频道',
        pluginsRepos: '自定义插件仓库',
        pluginsDev: '本地开发插件路径 (Dev Plugins)',
        expDebug: '开发者与调试',
        expRender: '渲染与后处理',
      },
      languageDefault: '默认',
      reposActive: '已启用',
      reposAvailable: '可用',
      retryRepo: '重试',
      removeRepo: '移除仓库',
      removeDevPath: '移除路径',
      moveUp: '上移',
      moveDown: '下移',
      addRepoPlaceholder: '输入插件库 JSON 地址...',
      addDevPathPlaceholder: '输入本地开发插件路径或 DLL...',
      addBtn: '添加',
      saveBtn: '保存',
      clearHidden: '清除已隐藏插件列表',
      openStyleEditor: '打开 ImGui 样式编辑器',
      openNotificationPos: '调整通知弹窗位置',
      retryMcp: '重试启动 MCP 服务',
      mcpStopped: '已停止',
      noSearchResults: '没有匹配的设置项。',
      chatGroups: {
        common: '常用',
        social: '聊天频道',
        linkshells: '通讯贝 / 跨服贝',
        combat: '战斗与拾取',
        system: '系统与活动',
      },
      items: {
        languageLabel: '界面语言',
        languageKeywords: '界面语言 Language',
        chatChannelLabel: 'Dalamud 聊天频道',
        chatChannelKeywords: 'Dalamud 聊天频道 Chat',
        waitForPluginsLabel: '游戏加载前等待插件',
        waitForPluginsKeywords: '游戏加载前等待插件 wait',
        welcomeMsgLabel: '发送 Dalamud 欢迎消息',
        welcomeMsgKeywords: '欢迎消息 welcome',
        systemMenuLabel: '在系统菜单中添加 Dalamud 条目',
        systemMenuKeywords: '系统菜单添加 Dalamud',
        dutyFlashLabel: '匹配成功时闪烁任务栏图标',
        dutyFlashKeywords: '匹配成功任务栏闪烁 taskbar',
        dutyChatLabel: '进入副本时发送聊天栏消息',
        dutyChatKeywords: '进入副本聊天消息 duty',
        marketUploadLabel: '匿名上传市场板数据 (Universalis)',
        marketUploadKeywords: '匿名上传市场数据 Universalis',
        themeKeywords: '主题 颜色 圆角 模糊 theme accent css imgui',
        uiScaleLabel: '全局界面与字体缩放比例',
        uiScaleReset: '重置为 100%',
        uiScaleKeywords: '全局字体缩放 scale',
        uiBackendLabel: '内置界面模式',
        uiBackendKeywords: '内置界面模式 经典 ImGui WebUI legacy',
        hideOnUiHideLabel: '游戏界面隐藏时隐藏插件 UI',
        hideOnUiHideKeywords: '界面隐藏时隐藏插件 UI hide',
        hideOnCutsceneLabel: '过场动画期间隐藏插件 UI',
        hideOnCutsceneKeywords: '过场动画隐藏 cutscene',
        hideOnGposeLabel: '探索模式 (GPose) 下隐藏插件 UI',
        hideOnGposeKeywords: 'GPose 隐藏拍照',
        multiMonitorLabel: '启用多显示器窗口拖拽',
        multiMonitorKeywords: '多显示器视口 multi-monitor',
        dockingLabel: '启用 ImGui 窗口停靠',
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
        imeOpacityKeywords: '输入法状态指示器 IME',
        useSoilLabel: '优先使用插件库分类',
        useSoilKeywords: '使用库分类 Soil',
        allowTestingLabel: '允许接收选定插件的测试版本',
        allowTestingKeywords: '接收测试版本 testing',
        periodicUpdatesLabel: '定时后台检查插件更新',
        periodicUpdatesKeywords: '定时检查更新',
        updateDisabledLabel: '更新已禁用的插件',
        updateDisabledKeywords: '自动更新禁用插件',
        reposKeywords: '自定义插件仓库 repo',
        devPathsKeywords: '本地开发插件路径 dev',
        dtrSwapLabel: '反转“基本信息”栏排列方向',
        dtrSwapKeywords: '翻转信息栏顺序 DTR',
        devModeLabel: '开发者模式（需重启）',
        devModeKeywords: '开发者模式 devMode',
        mcpPortLabel: 'MCP 调试服务器端口',
        mcpPortKeywords: 'MCP 调试服务器端口',
        blurStrengthLabel: '窗口毛玻璃效果强度系数',
        blurStrengthKeywords: '毛玻璃效果强度 blur',
        reshadeModeLabel: 'ReShade 处理模式（重启生效）',
        reshadeModeKeywords: 'ReShade 处理模式',
      },
      themeStudio: {
        title: 'WebUI 主题与 CSS 令牌',
        subtitle: '以 Liquid Glass CSS 变量为主导，自动推送到全部内置与插件 WebView',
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
        syncToImGui: '同步投影至传统 ImGui 插件样式',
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
      branch: 'Branch',
      apiLevel: 'API Version',
      clientStructs: 'FFXIVClientStructs',
      gameVersion: 'Game Version',
      runtime: '.NET Runtime',
      managedMemory: 'Managed Memory',
      loadedPlugins: '已启用插件',
      openConsole: 'Dalamud Console',
      openRepo: 'GitHub 仓库',
      creditsOss: '开源项目与依赖',
      creditsLicense: '许可协议：GNU AGPL v3+',
    },
  },
  error: {
    title: 'Plugin Error',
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
      openLog: 'Dalamud Console',
      logLevel: '日志播报等级',
      syncLog: '以同步方式输出日志',
      openData: '数据',
      openSettings: '设置',
      openComponentDemo: '预设 ImGui 组件',
      openColorsDemo: '预设颜色预览',
      openSelfTest: '自检',
      openStyleEditor: '样式编辑器',
      openProfiler: '性能分析器',
      openHitch: 'Hitch 设置',
      unloadDalamud: '卸载 Dalamud',
      restartGame: '重启游戏',
      killGame: '关闭游戏',
      addonLifecycle: '启用 Addon Lifecycle',
      agentLifecycle: '启用 Agent Lifecycle',
      monospaceTest: '测试窗口使用等宽字体',
      imguiDemo: 'ImGui Demo',
      implotDemo: 'ImPlot Demo',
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
      locUi: '跟随系统 UI 语言',
    },
    status: {
      uiHidden: 'UI 已隐藏',
      safeMode: '安全模式',
      memory: '内存',
      vram: '显存',
      apiLevel: 'API 等级',
      loadedPlugins: '已安装插件',
    },
  },
  diagnostics: {
    title: 'Dalamud Diagnostics',
    tabs: {
      draw: 'Draw',
      framework: 'Framework',
      hooks: 'Hooks',
      profiler: '性能分析器',
      hitch: 'Hitch',
      webview: 'WebView',
    },
    searchPlaceholder: '搜索插件、方法或 Hook...',
    enableDrawTracking: '启用绘制耗时采样',
    enableFrameworkTracking: '启用 Framework 更新采样',
    showDalamudHooks: '显示 Dalamud 内部 Hooks',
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
      detour: 'Detour 函数',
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
      desc: '配置主线程与网络包处理的卡顿警告阈值（毫秒），超过阈值将在日志中记录诊断信息。',
      uiBuilder: 'UiBuilder 绘制阈值',
      frameworkUpdate: 'Framework 更新阈值',
      gameNetworkUp: '上行网络处理阈值',
      gameNetworkDown: '下行网络处理阈值',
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
    loadedLabel: '已加载插件',
    openHub: '插件',
    openSettings: '设置',
    openLog: 'Console',
    openDiagnostics: 'Diagnostics',
    entriesTitle: '标题栏扩展入口',
    noEntries: '暂无其他插件注册标题栏入口。',
  },
};

const EN: UiMessages = {
  app: {
    renderError: 'Render error',
    reload: 'Reload',
    routeNotFound: 'Route is not available in this build',
  },
  shell: {
    controls: 'Controls',
    foldPanel: 'Fold panel',
    expandPanel: 'Expand panel',
    closeWindow: 'Close window',
    resizeHint: 'Drag corner to resize',
  },
  console: {
    title: 'Dalamud Console',
    searchPlaceholder: 'Filter regex / source...',
    highlightPlaceholder: 'Highlight regex...',
    minLevel: 'Min level',
    filters: 'Sources',
    uncaught: 'Uncaught',
    autoScroll: 'Auto-scroll',
    autoOpen: 'Open at startup',
    limitLabel: 'Buffer lines limit',
    apply: 'Apply',
    clear: 'Clear',
    copySelected: 'Copy selected',
    copyAll: 'Copy all',
    copyFile: 'Copy log file',
    openFile: 'Open log folder',
    addSource: 'Add source',
    allSources: 'Select source',
    removeSource: 'Remove',
    sourceRegexPlaceholder: 'Regex filter for this source...',
    jumpToLatest: 'Jump to latest',
    commandPlaceholder: 'Enter console command (Tab complete, Up/Down history)...',
    send: 'Send',
    linesUnit: 'lines',
    selectedCount: 'selected',
    copiedNotice: 'Copied to clipboard',
    emptyState: 'No log entries match the active filters.',
    loadingRange: 'Loading log window...',
    optionsTitle: 'Console Options',
  },
  hub: {
    title: 'Dalamud',
    safeModeBanner: 'Safe Mode is active; plugin loading and installs are paused.',
    refresh: 'Refresh',
    loadedPluginsLabel: 'Active',
    nav: {
      installed: 'Installed',
      discover: 'Discover',
      profiles: 'Profiles',
      changelogs: 'Changelogs',
      settings: 'Settings',
      about: 'About',
    },
    installed: {
      searchPlaceholder: 'Search installed plugins, authors, or tags...',
      filterAll: 'All',
      filterEnabled: 'Enabled',
      filterDisabled: 'Disabled',
      filterUpdates: 'Updates',
      filterDev: 'Dev',
      filterFavorites: 'Favorites',
      updateAll: 'Update All',
      empty: 'No installed plugins match the current filters.',
      openUi: 'Open',
      openConfig: 'Config',
      update: 'Update',
      reload: 'Reload',
      uninstall: 'Uninstall',
      confirmUninstall: 'Confirm Uninstall',
      resetConfig: 'Reset Config',
      openDir: 'Folder',
      openConfigFile: 'Config File',
      favorite: 'Favorite',
      pinned: 'Pin',
      testing: 'Testing',
      devTag: 'Dev',
      outdatedTag: 'Outdated API',
      bannedTag: 'Banned',
      enableAria: 'Enable',
      disableAria: 'Disable',
    },
    discover: {
      searchPlaceholder: 'Search available plugins, authors, or tags...',
      hideInstalled: 'Hide installed',
      showUnsupported: 'Show unsupported',
      sortDownloads: 'Downloads',
      sortUpdated: 'Updated',
      sortName: 'Name',
      install: 'Install',
      installTesting: 'Install Testing',
      installedTag: 'Installed',
      unsupportedTag: 'Unsupported',
      empty: 'No available plugins match the search query.',
      repoPage: 'Project URL',
      downloads: 'downloads',
      failedRepos: 'repo(s) failed to load',
      retry: 'Retry',
      loadingRepos: 'Loading plugin repositories...',
      groupByRepo: 'Group by repo',
      showMore: 'Show more',
      unknownRepo: 'Unknown repo',
    },
    changelogs: {
      searchPlaceholder: 'Search changelogs or plugin names...',
      empty: 'No plugin changelogs match the search query.',
    },
    profiles: {
      enableTitle: 'Plugin Profiles (Experimental)',
      enableDesc: 'Group plugins into shareable profiles with per-character rules and chat commands.',
      enableBtn: 'Enable Profiles',
      createPlaceholder: 'New profile name...',
      createBtn: 'Create Profile',
      importBtn: 'Import',
      importPlaceholder: 'Paste profile share string...',
      importConfirm: 'Import',
      importError: 'Invalid profile share string.',
      defaultBadge: 'Default',
      pluginsCount: 'plugins',
      deleteBtn: 'Delete',
      confirmDeleteBtn: 'Confirm',
      renameLabel: 'Profile Name',
      saveNameBtn: 'Rename',
      startupPolicyLabel: 'Startup Policy',
      policyRemember: 'Remember Last State',
      policyAlwaysEnable: 'Always Enable on Boot',
      policyAlwaysDisable: 'Always Disable on Boot',
      exportBtn: 'Copy Share String',
      exported: 'Copied',
      cloneBtn: 'Clone',
      addPluginPlaceholder: 'Select plugin to add...',
      addPluginBtn: 'Add',
      removePluginBtn: 'Remove',
      emptyPlugins: 'No plugins in this profile yet.',
      notInstalledTag: 'Not Installed',
      multiActiveHint: 'Multiple profiles can run together; unassigned plugins stay active under DEFAULT.',
      defaultAlwaysActive: 'Always Active',
    },
    settings: {
      searchPlaceholder: 'Search all settings...',
      tabs: {
        general: 'General',
        look: 'Look & Feel',
        plugins: 'Plugins & Repos',
        dtr: 'Server Info Bar',
        experimental: 'Experimental',
      },
      sections: {
        generalLangChat: 'Language & Chat',
        generalStartup: 'Startup & Integration',
        generalDutyMarket: 'Duty & Market',
        lookScaleMode: 'Scale & Interface Mode',
        lookAutoHide: 'Auto-Hide Visibility',
        lookWindow: 'Window & Input Behavior',
        lookLegacyTools: 'Legacy Tools',
        pluginsUpdates: 'Updates & Channels',
        pluginsRepos: 'Plugin Repositories',
        pluginsDev: 'Dev Plugin Locations',
        expDebug: 'Developer & Diagnostics',
        expRender: 'Rendering & Post-Processing',
      },
      languageDefault: 'Default',
      reposActive: 'active',
      reposAvailable: 'avail',
      retryRepo: 'Retry',
      removeRepo: 'Remove repo',
      removeDevPath: 'Remove path',
      moveUp: 'Move up',
      moveDown: 'Move down',
      addRepoPlaceholder: 'Repository pluginmaster URL...',
      addDevPathPlaceholder: 'Dev plugin folder or DLL path...',
      addBtn: 'Add',
      saveBtn: 'Save',
      clearHidden: 'Clear hidden plugins',
      openStyleEditor: 'Open Style Editor',
      openNotificationPos: 'Notification Position',
      retryMcp: 'Retry MCP Server',
      mcpStopped: 'Stopped',
      noSearchResults: 'No matching settings found.',
      chatGroups: {
        common: 'Common',
        social: 'Chat',
        linkshells: 'Linkshells',
        combat: 'Combat & Loot',
        system: 'System & World',
      },
      items: {
        languageLabel: 'Language',
        languageKeywords: 'Interface Language',
        chatChannelLabel: 'Dalamud Chat Channel',
        chatChannelKeywords: 'Dalamud Chat Channel',
        waitForPluginsLabel: 'Wait for plugins before resuming game',
        waitForPluginsKeywords: 'Wait for plugins on load',
        welcomeMsgLabel: 'Print Dalamud welcome message',
        welcomeMsgKeywords: 'Print Dalamud welcome message',
        systemMenuLabel: 'Add Dalamud entries to game System Menu',
        systemMenuKeywords: 'System menu integration',
        dutyFlashLabel: 'Flash taskbar on Duty Finder pop',
        dutyFlashKeywords: 'Duty Finder taskbar flash',
        dutyChatLabel: 'Print chat message when entering duty',
        dutyChatKeywords: 'Duty entry chat message',
        marketUploadLabel: 'Upload anonymous market data',
        marketUploadKeywords: 'Upload anonymous market data Universalis',
        themeKeywords: 'theme preset color accent radius blur css imgui',
        uiScaleLabel: 'Global UI Scale',
        uiScaleReset: 'Reset to 100%',
        uiScaleKeywords: 'Global UI Scale',
        uiBackendLabel: 'Built-in UI Mode',
        uiBackendKeywords: 'Built-in UI Mode Legacy ImGui WebUI',
        hideOnUiHideLabel: 'Hide plugin UI when game HUD is hidden',
        hideOnUiHideKeywords: 'Hide UI on game UI hide',
        hideOnCutsceneLabel: 'Hide plugin UI during cutscenes',
        hideOnCutsceneKeywords: 'Hide UI during cutscenes',
        hideOnGposeLabel: 'Hide plugin UI during GPose',
        hideOnGposeKeywords: 'Hide UI during GPose',
        multiMonitorLabel: 'Enable multi-monitor windows',
        multiMonitorKeywords: 'Multi-monitor windows',
        dockingLabel: 'Enable ImGui window docking',
        dockingKeywords: 'Window docking',
        reduceMotionsLabel: 'Reduce UI motions',
        reduceMotionsKeywords: 'Reduce motions',
        showTsmLabel: 'Show title screen menu',
        showTsmKeywords: 'Show title screen menu TSM',
        defaultInstalledLabel: 'Open Installed plugins tab by default',
        defaultInstalledKeywords: 'Open Installed tab by default',
        gamepadNavLabel: 'Control plugins via gamepad',
        gamepadNavKeywords: 'Gamepad plugin navigation',
        imeOpacityLabel: 'CJK IME Indicator Opacity',
        imeOpacityKeywords: 'IME state indicator opacity',
        useSoilLabel: 'Use repository plugin categorization',
        useSoilKeywords: 'Use repository categories Soil',
        allowTestingLabel: 'Allow opt-in plugin testing builds',
        allowTestingKeywords: 'Receive plugin test versions testing',
        periodicUpdatesLabel: 'Check periodically for updates',
        periodicUpdatesKeywords: 'Check periodically for updates',
        updateDisabledLabel: 'Update disabled plugins',
        updateDisabledKeywords: 'Update disabled plugins',
        reposKeywords: 'Plugin Repositories repo',
        devPathsKeywords: 'Dev Plugin Locations',
        dtrSwapLabel: 'Invert Server Info Bar alignment',
        dtrSwapKeywords: 'Invert Server Info Bar order DTR',
        devModeLabel: 'Developer mode (restart required)',
        devModeKeywords: 'Developer mode devMode',
        mcpPortLabel: 'MCP Debug Server Port',
        mcpPortKeywords: 'MCP debug server port',
        blurStrengthLabel: 'Backdrop Blur Strength',
        blurStrengthKeywords: 'Background blur strength',
        reshadeModeLabel: 'ReShade Handling Mode (restart)',
        reshadeModeKeywords: 'ReShade Handling Mode',
      },
      themeStudio: {
        title: 'WebUI Theme & CSS Tokens',
        subtitle: 'CSS-first Liquid Glass palette synced across built-in and plugin WebViews',
        presets: {
          default: 'Liquid Blue',
          midnight: 'Midnight',
          rose: 'Rose',
          emerald: 'Emerald',
          light: 'Daylight',
          custom: 'Custom',
        },
        accent: 'Accent',
        surfaceAcrylic: 'Acrylic Surface',
        surfaceGaussian: 'Gaussian Surface',
        textColor: 'Text Color',
        borderColor: 'Border Highlight',
        radiusPx: 'Window Radius',
        blurScale: 'Blur Scale',
        syncToImGui: 'Project palette to legacy ImGui plugins',
        extractFromImGui: 'Extract from ImGui',
        resetTheme: 'Reset Default',
        cssPanelBtn: 'CSS / JSON Import & Export',
        cssPlaceholder: 'Paste :root { --ui-accent: ... } or JSON...',
        copyCss: 'Copy CSS',
        applyCss: 'Apply Snippet',
        copied: 'Copied',
        invalidCss: 'No valid --ui-* tokens or JSON found',
      },
    },
    about: {
      subtitle: 'FFXIV Plugin Framework',
      dalamudVersion: 'Dalamud',
      branch: 'Branch',
      apiLevel: 'API Version',
      clientStructs: 'FFXIVClientStructs',
      gameVersion: 'Game Version',
      runtime: '.NET Runtime',
      managedMemory: 'Managed Memory',
      loadedPlugins: 'Loaded Plugins',
      openConsole: 'Open Console',
      openRepo: 'GitHub Repository',
      creditsOss: 'Open Source Projects',
      creditsLicense: 'Licensed under GNU AGPL v3+',
    },
  },
  error: {
    title: 'Plugin Error',
    subtitle: 'An unhandled exception occurred while drawing this window. Retry, reload, or disable the plugin.',
    countUnit: 'x',
    retry: 'Retry Render',
    reload: 'Reload Plugin',
    disable: 'Disable Plugin',
    copy: 'Copy Details',
    openLog: 'Open Console',
    dismiss: 'Dismiss',
    dismissAll: 'Dismiss All',
    stackTrace: 'Stack Trace',
    empty: 'No active plugin render errors.',
  },
  devbar: {
    menus: {
      dalamud: 'Dalamud',
      draw: 'Draw',
      game: 'Game',
      plugins: 'Plugins',
      localization: 'Localization',
    },
    actions: {
      hideBar: 'Hide Dev Menu Bar',
      openAtStartup: 'Open Dev Bar at Startup',
      openLog: 'Console Log',
      logLevel: 'Minimum Log Level',
      syncLog: 'Write Logs Synchronously',
      openData: 'Data Explorer',
      openSettings: 'Hub & Settings',
      openComponentDemo: 'Component Demo',
      openColorsDemo: 'Colors Demo',
      openSelfTest: 'Self Test',
      openStyleEditor: 'Style Editor',
      openProfiler: 'Startup Profiler',
      openHitch: 'Hitch Settings',
      unloadDalamud: 'Unload Dalamud',
      restartGame: 'Restart Game',
      killGame: 'Kill Game Process',
      addonLifecycle: 'Addon Lifecycle',
      agentLifecycle: 'Agent Lifecycle',
      monospaceTest: 'Monospace Test Windows',
      imguiDemo: 'ImGui Demo',
      implotDemo: 'ImPlot Demo',
      imguiMetrics: 'ImGui Metrics',
      clearFocus: 'Clear Window Focus',
      exportStyle: 'Export Style to Log',
      showTelemetry: 'Show Telemetry Strip',
      exDefault: 'Default Exception Handler',
      exDebug: 'Debug Exception Handler',
      exNone: 'Disable Game Exception Handler',
      openPlugins: 'Plugin Hub',
      clearIconCache: 'Clear Icon Cache',
      openStats: 'Plugin Statistics',
      printPlugins: 'Print Installed Plugins',
      scanDevPlugins: 'Scan Dev Plugins',
      loadBanned: 'Load Banned Plugins',
      disableSafeMode: 'Disable Safe Mode',
      exportLoc: 'Export Localizable Strings',
      locFallback: 'Fallbacks',
      locUi: 'UI Culture',
    },
    status: {
      uiHidden: 'UI Hidden',
      safeMode: 'Safe Mode',
      memory: 'Mem',
      vram: 'VRAM',
      apiLevel: 'API Level',
      loadedPlugins: 'Installed',
    },
  },
  diagnostics: {
    title: 'Dalamud Diagnostics',
    tabs: {
      draw: 'Draw Times',
      framework: 'Framework',
      hooks: 'Hooks',
      profiler: 'Profiler',
      hitch: 'Hitch',
      webview: 'WebView',
    },
    searchPlaceholder: 'Search plugin, method, or hook...',
    enableDrawTracking: 'Enable Draw Time Tracking',
    enableFrameworkTracking: 'Enable Framework Update Tracking',
    showDalamudHooks: 'Show Dalamud Hooks',
    reset: 'Reset',
    totalLast: 'Total Last',
    totalAvg: 'Total Avg',
    collectiveAvg: 'Collective Avg',
    leakedStyles: 'Styles',
    leakedColors: 'Colors',
    leakedFonts: 'Fonts',
    leakedDisableds: 'Disabled',
    cols: {
      plugin: 'Plugin',
      last: 'Last',
      longest: 'Peak',
      average: 'Average',
      leaks: 'Leaks',
      method: 'Method / Handler',
      detour: 'Detour Target',
      address: 'Address',
      status: 'Status',
      backend: 'Backend',
    },
    profiler: {
      empty: 'No startup timing spans recorded.',
      spanRange: 'Span Range',
      entriesCount: 'Spans',
      mainThread: 'Main Thread',
      workerThread: 'Worker',
      duration: 'Duration',
      parent: 'Parent',
    },
    hitch: {
      desc: 'Configure frame and packet hitch detection thresholds in milliseconds.',
      uiBuilder: 'UiBuilder Draw Hitch',
      frameworkUpdate: 'Framework Update Hitch',
      gameNetworkUp: 'Game Network Up Hitch',
      gameNetworkDown: 'Game Network Down Hitch',
    },
    webview: {
      searchPlaceholder: 'Search WebView windows...',
      hostStatus: 'CEFHost Status',
      hostRunning: 'Running',
      hostStopped: 'Stopped',
      hostIdleCountdown: 'Idle GC in',
      activeSurfaces: 'Active Surfaces',
      totalWindows: 'Windows',
      runGC: 'Run GC Now',
      reclaimBtn: 'Reclaim',
      gcPolicyHint:
        'Closed windows reclaim after {surfaceSec}s; ' +
        'idle CEFHost stops {hostSec}s later. Hidden open windows stay warm.',
      stateVisible: 'Visible',
      stateHidden: 'Hidden (Warm)',
      stateClosing: 'Closing',
      stateDormant: 'Dormant',
      cols: {
        window: 'Window',
        state: 'State',
        size: 'Size',
        frames: 'Frames',
        copyMs: 'Copy',
        action: 'Action',
      },
    },
    emptyRows: 'No diagnostic rows match the current filter.',
    trackingOffHint: 'Enable tracking above to capture live plugin timings.',
  },
  titlemenu: {
    badgeTitle: 'Dalamud',
    loadedLabel: 'Loaded Plugins',
    openHub: 'Open Hub',
    openSettings: 'Settings',
    openLog: 'Console Log',
    openDiagnostics: 'Diagnostics',
    entriesTitle: 'Title Screen Actions',
    noEntries: 'No plugin title screen entries registered.',
  },
};

export function detectLocale(preferred?: string | null): UiLocale {
  const raw = (preferred ?? (typeof navigator !== 'undefined' ? navigator.language : 'zh')).toLowerCase();
  return raw.startsWith('zh') ? 'zh' : 'en';
}

export function getMessages(locale: UiLocale): UiMessages {
  return locale === 'zh' ? ZH : EN;
}
