import { invoke } from '@dalamud-dr/webview';

export async function invokeSafe<T = unknown>(
  command: string,
  payload?: unknown,
  fallback?: T,
): Promise<T | undefined> {
  try {
    return await invoke<T>(command, payload);
  } catch (err) {
    console.warn(`[Dalamud.WebUI] bridge command "${command}" failed:`, err);
    return fallback;
  }
}
