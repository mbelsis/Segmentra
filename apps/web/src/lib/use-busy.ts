import { useCallback, useRef, useState } from 'react';

/**
 * Busy guard for a button that sends a request: `run(fn)` does nothing while an earlier `fn` is still running, so a
 * double click cannot create the same thing twice. `busy` is for disabling the button.
 */
export function useBusy(): [boolean, (fn: () => Promise<void>) => Promise<void>] {
  const [busy, setBusy] = useState(false);
  // The ref decides: two clicks in one frame both see the same `busy` state.
  const running = useRef(false);
  const run = useCallback(async (fn: () => Promise<void>) => {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    try {
      await fn();
    } finally {
      running.current = false;
      setBusy(false);
    }
  }, []);
  return [busy, run];
}
