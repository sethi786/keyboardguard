/**
 * OutlookScanner — real-time compliance checking in the Outlook compose pane.
 *
 * Shows a task pane with violation status as the user types.
 * The onSend handler (commands/onSend.ts) provides the blocking enforcement;
 * this scanner provides the real-time feedback UX.
 */

import type { EvalResult } from "@keyboardguard/shared";
import { PolicyClient } from "./PolicyClient.js";
import { renderViolations } from "./ui.js";

let debounceTimer: ReturnType<typeof setTimeout> | null = null;
const DEBOUNCE_MS = 800;

export class OutlookScanner {
  private policyClient: PolicyClient;

  constructor() {
    this.policyClient = PolicyClient.getInstance();
  }

  /** Start monitoring the compose item body for changes */
  start(): void {
    Office.context.mailbox.item?.body.getAsync(
      Office.CoercionType.Text,
      () => void this.scan()
    );

    // Poll for changes every DEBOUNCE_MS (Office.js has no body change event in compose)
    setInterval(() => void this.scan(), DEBOUNCE_MS);
  }

  private async scan(): Promise<void> {
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(async () => {
      const item = Office.context.mailbox.item;
      if (!item) return;

      const body = await new Promise<string>((resolve) => {
        item.body.getAsync(Office.CoercionType.Text, (r) =>
          resolve(r.status === Office.AsyncResultStatus.Succeeded ? r.value : "")
        );
      });

      const result = await this.policyClient.evaluate(body);
      renderViolations(result);
    }, DEBOUNCE_MS);
  }
}
