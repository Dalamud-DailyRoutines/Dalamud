import '@dalamud-dr/ui/styles.css';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';

function mountApp() {
  const el = document.getElementById('root');
  if (!el) return;
  createRoot(el).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

// Wait briefly for OnFrameLoadStart bridge injection on VirtualHost load.
if (window.dalamud) {
  mountApp();
} else {
  const deadline = performance.now() + 250;
  const timer = window.setInterval(() => {
    if (window.dalamud || performance.now() >= deadline) {
      window.clearInterval(timer);
      mountApp();
    }
  }, 16);
}
