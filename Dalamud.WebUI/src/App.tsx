import { Button, Surface, WindowShell } from '@dalamud-dr/ui';
import { useDalamudChannel } from '@dalamud-dr/webview/react';
import { MotionConfig } from 'motion/react';
import { Component, type ErrorInfo, type ReactNode, Suspense, lazy, useEffect, useState } from 'react';
import { MESSAGES, type UIMessages } from '@/i18n/messages';
import type { DiagnosticsTab } from '@/views/diagnostics/DiagnosticsTypes';
import type { HubSection } from '@/views/hub/types';

const ConsoleView = lazy(() => import('@/views/ConsoleView').then((m) => ({ default: m.ConsoleView })));
const DevBarView = lazy(() => import('@/views/DevBarView').then((m) => ({ default: m.DevBarView })));
const DiagnosticsView = lazy(() =>
  import('@/views/diagnostics/DiagnosticsView').then((m) => ({ default: m.DiagnosticsView })),
);
const ErrorView = lazy(() => import('@/views/ErrorView').then((m) => ({ default: m.ErrorView })));
const HubView = lazy(() => import('@/views/hub/HubView').then((m) => ({ default: m.HubView })));
const TitleMenuView = lazy(() => import('@/views/TitleMenuView').then((m) => ({ default: m.TitleMenuView })));

interface HostContextState {
  readonly reduceMotions?: boolean;
}

const VALID_HUB_SECTIONS: ReadonlySet<HubSection> = new Set([
  'installed',
  'discover',
  'profiles',
  'changelogs',
  'settings',
  'about',
]);

const VALID_DIAG_TABS: ReadonlySet<DiagnosticsTab> = new Set([
  'draw',
  'framework',
  'hooks',
  'profiler',
  'hitch',
  'webview',
]);

class ViewErrorBoundary extends Component<
  { route: string; labels: UIMessages['shell']; appMessages: UIMessages['app']; children: ReactNode },
  { hasError: boolean; message: string }
> {
  state = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error.message };
  }

  componentDidUpdate(prevProps: { route: string }) {
    if (this.state.hasError && prevProps.route !== this.props.route) {
      this.setState({ hasError: false, message: '' });
    }
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {}

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <WindowShell title="Dalamud" labels={this.props.labels}>
        <Surface
          material="glass"
          className="col-span-12 flex flex-col items-center justify-center gap-3 p-6 text-center"
        >
          <div className="text-xs font-semibold text-[color:var(--ui-text)]">
            {this.state.message || this.props.appMessages.renderError}
          </div>
          <Button variant="pillBlue" size="xs" onClick={() => window.location.reload()}>
            {this.props.appMessages.reload}
          </Button>
        </Surface>
      </WindowShell>
    );
  }
}

function resolveRoute(): string {
  const hash = window.location.hash.replace(/^#\/?/, '').trim();
  return hash || 'console';
}

export function App() {
  const [route, setRoute] = useState<string>(resolveRoute);
  const hostContext = useDalamudChannel<HostContextState>('core.context');

  useEffect(() => {
    const onHashChange = () => setRoute(resolveRoute());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const messages = MESSAGES;

  let content = (
    <WindowShell title={`Dalamud (#${route})`} labels={messages.shell}>
      <Surface
        material="glass"
        className="col-span-12 flex items-center justify-center p-6 text-xs text-[color:var(--ui-text-muted)]"
      >
        {messages.app.routeNotFound}: #{route}
      </Surface>
    </WindowShell>
  );

  if (route === 'console' || route.startsWith('console/')) {
    content = <ConsoleView messages={messages} />;
  } else if (route === 'hub' || route.startsWith('hub/')) {
    const rawSub = route.split('/')[1] as HubSection | undefined;
    const sub = rawSub && VALID_HUB_SECTIONS.has(rawSub) ? rawSub : undefined;
    content = <HubView messages={messages} initialRouteSection={sub} />;
  } else if (route === 'error' || route.startsWith('error/')) {
    content = <ErrorView messages={messages} />;
  } else if (route === 'devbar' || route.startsWith('devbar/')) {
    content = <DevBarView messages={messages} />;
  } else if (route === 'diagnostics' || route.startsWith('diagnostics/')) {
    const rawSub = route.split('/')[1] as DiagnosticsTab | undefined;
    const sub = rawSub && VALID_DIAG_TABS.has(rawSub) ? rawSub : undefined;
    content = <DiagnosticsView messages={messages} initialTab={sub} />;
  } else if (route === 'titlemenu' || route.startsWith('titlemenu/')) {
    content = <TitleMenuView messages={messages} />;
  }

  return (
    <MotionConfig reducedMotion={hostContext?.reduceMotions ? 'always' : 'user'}>
      <ViewErrorBoundary route={route} labels={messages.shell} appMessages={messages.app}>
        <Suspense fallback={null}>{content}</Suspense>
      </ViewErrorBoundary>
    </MotionConfig>
  );
}
