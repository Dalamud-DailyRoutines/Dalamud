import path from 'node:path';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webviewSdkDir = path.resolve(__dirname, '../lib/Dalamud.WebView/packages/webview/src');
const uiKitDir = path.resolve(__dirname, '../lib/Dalamud.WebView/packages/ui/src');
const nm = path.resolve(__dirname, 'node_modules');

export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
      '@dalamud-dr/webview/react': path.join(webviewSdkDir, 'react.ts'),
      '@dalamud-dr/webview': path.join(webviewSdkDir, 'core.ts'),
      '@dalamud-dr/ui/styles.css': path.join(uiKitDir, 'styles/dalamud-ui.css'),
      '@dalamud-dr/ui/motion': path.join(uiKitDir, 'motion.ts'),
      '@dalamud-dr/ui/utils': path.join(uiKitDir, 'utils.ts'),
      '@dalamud-dr/ui': path.join(uiKitDir, 'index.ts'),
      'class-variance-authority': path.join(nm, 'class-variance-authority'),
      clsx: path.join(nm, 'clsx'),
      'lucide-react': path.join(nm, 'lucide-react'),
      'motion/react': path.join(nm, 'motion/react'),
      motion: path.join(nm, 'motion'),
      'tailwind-merge': path.join(nm, 'tailwind-merge'),
      react: path.join(nm, 'react'),
      'react-dom': path.join(nm, 'react-dom'),
    },
  },
  build: {
    outDir: 'UIRoot',
    emptyOutDir: true,
    sourcemap: false,
  },
});
