/**
 * MySecret - Obsidian Transparent Encryption Plugin
 * External Biometric Bridge URL Field Controller
 *
 * Keeps the settings text field from writing partial URL prefixes (or
 * spamming warnings) on every keystroke while the user types on a phone.
 */

import { validateBridgeUrl } from '../biometrics/bridge-url';

export interface BridgeUrlFieldCallbacks {
  /** Persists the already normalized URL (empty string clears it). */
  persist(normalized: string): void | Promise<void>;
  /** Shows a single, user-visible validation warning. */
  notify(reason: string): void;
  setTimer(fn: () => void, ms: number): unknown;
  clearTimer(handle: unknown): void;
  /** Debounce applied to valid URLs while typing. Defaults to 400 ms. */
  delayMs?: number;
}

export interface BridgeUrlFieldController {
  /** Handles an input event without saving invalid/partial prefixes. */
  onChange(raw: string): void;
  /**
   * Validates on blur: normalizes and persists a valid URL, returns the
   * normalized value to write back to the input, or null when invalid
   * (after notifying the user once).
   */
  onBlur(raw: string): string | null;
  cancel(): void;
}

export function createBridgeUrlField(callbacks: BridgeUrlFieldCallbacks): BridgeUrlFieldController {
  const delay = callbacks.delayMs ?? 400;
  let timer: unknown = null;

  const cancel = (): void => {
    if (timer !== null) {
      callbacks.clearTimer(timer);
      timer = null;
    }
  };

  return {
    onChange(raw: string): void {
      cancel();
      const trimmed = (raw || '').trim();

      // Clearing the field is a valid edit; save it after the debounce.
      if (!trimmed) {
        timer = callbacks.setTimer(() => {
          timer = null;
          callbacks.persist('');
        }, delay);
        return;
      }

      const validation = validateBridgeUrl(trimmed);
      // Partial or invalid input is never persisted and never warns while typing.
      if (!validation.valid) return;

      const normalized = validation.url;
      timer = callbacks.setTimer(() => {
        timer = null;
        callbacks.persist(normalized);
      }, delay);
    },

    onBlur(raw: string): string | null {
      cancel();
      const trimmed = (raw || '').trim();

      if (!trimmed) {
        callbacks.persist('');
        return '';
      }

      const validation = validateBridgeUrl(trimmed);
      if (!validation.valid) {
        callbacks.notify(validation.reason || 'La URL del puente no es válida.');
        return null;
      }

      callbacks.persist(validation.url);
      return validation.url;
    },

    cancel
  };
}
