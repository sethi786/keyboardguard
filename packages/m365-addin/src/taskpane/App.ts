/**
 * Task pane entry point.
 * Initializes Office.js, detects the host (Outlook vs Word), and starts the scanner.
 */

import { OutlookScanner } from "./OutlookScanner.js";
import { WordScanner } from "./WordScanner.js";
import { PolicyClient } from "./PolicyClient.js";
import { injectStyles } from "./ui.js";

Office.onReady(async (info) => {
  injectStyles();

  const policyClient = PolicyClient.getInstance();
  await policyClient.init();

  if (info.host === Office.HostType.Outlook) {
    const scanner = new OutlookScanner();
    scanner.start();
  } else if (info.host === Office.HostType.Word) {
    const scanner = new WordScanner();
    const scanBtn = document.getElementById("kg-scan-btn");
    if (scanBtn) {
      scanBtn.addEventListener("click", () => void scanner.scanDocument());
    }
    // Auto-scan on open
    await scanner.scanDocument();
  }
});
