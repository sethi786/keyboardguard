/**
 * Outlook OnSend event handler.
 *
 * Fired synchronously when the user clicks Send. If violations are found at
 * Block severity the send is cancelled and the user sees an error notification.
 * Warn violations allow sending but create an audit event.
 *
 * Registration: manifest.xml → ExtensionPoint xsi:type="Events"
 */

import type { EvalResult, Violation } from "@keyboardguard/shared";
import { PolicyClient } from "../taskpane/PolicyClient.js";
import { AuditClient } from "../taskpane/AuditClient.js";

/** Entry point called by Office.js on the OnMessageSend event */
export async function onSendHandler(
  event: Office.AddinCommands.Event
): Promise<void> {
  try {
    const item = Office.context.mailbox.item;
    if (!item) {
      event.completed({ allowEvent: true });
      return;
    }

    // Get compose body as plain text
    const body = await getBodyText(item);
    const subject = await getSubject(item);
    const fullText = `${subject}\n${body}`;

    // Evaluate against the cached policy (no network call)
    const policyClient = PolicyClient.getInstance();
    const result = await policyClient.evaluate(fullText);

    if (result.should_block) {
      const blockViolations = result.violations.filter(
        (v) => v.severity === "block"
      );
      showBlockNotification(blockViolations);
      event.completed({ allowEvent: false });

      // Still log the attempt
      await AuditClient.getInstance().logViolations(result.violations, "m365-outlook", "Outlook");
      return;
    }

    if (result.has_warnings) {
      // Warn — allow send but log
      await AuditClient.getInstance().logViolations(result.violations, "m365-outlook", "Outlook");
    }

    event.completed({ allowEvent: true });
  } catch (err) {
    console.error("KeyboardGuard onSend error:", err);
    // Fail open — don't block send on unexpected errors
    event.completed({ allowEvent: true });
  }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function getBodyText(item: Office.MessageCompose): Promise<string> {
  return new Promise((resolve, reject) => {
    item.body.getAsync(Office.CoercionType.Text, (result) => {
      if (result.status === Office.AsyncResultStatus.Succeeded) {
        resolve(result.value);
      } else {
        reject(result.error);
      }
    });
  });
}

function getSubject(item: Office.MessageCompose): Promise<string> {
  return new Promise((resolve, reject) => {
    item.subject.getAsync((result) => {
      if (result.status === Office.AsyncResultStatus.Succeeded) {
        resolve(result.value);
      } else {
        reject(result.error);
      }
    });
  });
}

function showBlockNotification(violations: Violation[]): void {
  const categories = [...new Set(violations.map((v) => v.category))].join(", ");
  const suggestions = violations
    .filter((v) => v.suggestion)
    .map((v) => `• ${v.suggestion}`)
    .join("\n");

  const message =
    `Your message was blocked by your organization's compliance policy.\n\n` +
    `Issue: ${categories}\n` +
    (suggestions ? `Suggestions:\n${suggestions}` : "Please revise your message before sending.");

  Office.context.mailbox.item?.notificationMessages.addAsync(
    "keyboardguard-block",
    {
      type: Office.MailboxEnums.ItemNotificationMessageType.ErrorMessage,
      message,
    }
  );
}
