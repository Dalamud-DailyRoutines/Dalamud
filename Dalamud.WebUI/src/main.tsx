import '@dalamud-dr/ui/styles.css';
import '@/styles/webui.css';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';

let mounted = false;

function mountApp() {
  if (mounted) return;
  const el = document.getElementById('root');
  if (!el) return;
  mounted = true;
  createRoot(el).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

// Wait for OnFrameLoadStart bridge injection or mount after fallback timeout.
if (window.dalamud) {
  mountApp();
} else {
  const timer = window.setTimeout(mountApp, 1000);
  window.addEventListener(
    'dalamud:ready',
    () => {
      window.clearTimeout(timer);
      mountApp();
    },
    { once: true },
  );
}
