/**
 * WordScanner — scans a Word document for policy violations.
 *
 * Reads the full document body via Word JS API, evaluates it against the policy,
 * and highlights violating ranges with a comment or highlight color.
 */

import type { Violation } from "@keyboardguard/shared";
import { PolicyClient } from "./PolicyClient.js";
import { renderViolations } from "./ui.js";

export class WordScanner {
  private policyClient: PolicyClient;

  constructor() {
    this.policyClient = PolicyClient.getInstance();
  }

  /** Scan the entire document and highlight violations */
  async scanDocument(): Promise<void> {
    await Word.run(async (context) => {
      const body = context.document.body;
      body.load("text");
      await context.sync();

      const result = await this.policyClient.evaluate(body.text);
      renderViolations(result);

      if (result.violations.length === 0) return;

      // Highlight violating terms in the document
      for (const violation of result.violations) {
        await this.highlightTerm(context, violation);
      }

      await context.sync();
    });
  }

  private async highlightTerm(
    context: Word.RequestContext,
    violation: Violation
  ): Promise<void> {
    const fragment = violation.matched_fragment.replace(/…$/, ""); // strip truncation marker
    if (!fragment || fragment.startsWith("[")) return; // skip ML-category markers

    const searchResults = context.document.body.search(fragment, {
      matchCase: false,
      matchWholeWord: true,
    });
    searchResults.load("items");
    await context.sync();

    for (const range of searchResults.items) {
      // Yellow highlight for warn, red for block
      range.font.highlightColor =
        violation.severity === "block" ? "#FF6B6B" : "#FFE066";

      // Add inline comment with suggestion
      if (violation.suggestion) {
        range.insertComment(`KeyboardGuard: ${violation.suggestion}`);
      }
    }
  }
}
