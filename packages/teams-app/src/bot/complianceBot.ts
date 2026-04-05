/**
 * KeyboardGuard Teams Compliance Bot.
 *
 * Responsibilities:
 * 1. Responds to admin commands (!policy, !report)
 * 2. Sends violation notifications to channel admins when Block events occur
 * 3. Posts educational culture messages when Warn events accumulate
 *
 * NOTE: Teams does not allow bots to intercept/delete messages before delivery.
 * Real-time blocking in Teams is achieved via the browser extension (Phase 3)
 * or via a custom Teams messaging extension. This bot handles notifications
 * and reporting.
 */

import {
  ActivityHandler,
  MessageFactory,
  TurnContext,
  type BotFrameworkAdapter,
} from "botbuilder";

export class ComplianceBot extends ActivityHandler {
  constructor() {
    super();

    this.onMessage(async (context, next) => {
      await this.handleMessage(context);
      await next();
    });

    this.onMembersAdded(async (context, next) => {
      for (const member of context.activity.membersAdded ?? []) {
        if (member.id !== context.activity.recipient.id) {
          await context.sendActivity(
            MessageFactory.text(
              "👋 **KeyboardGuard** is now active in this channel.\n\n" +
                "I'll help your team maintain respectful, inclusive communication.\n\n" +
                "Type `!policy` to see the current compliance policy, or `!report` for a violations summary."
            )
          );
        }
      }
      await next();
    });
  }

  private async handleMessage(context: TurnContext): Promise<void> {
    const text = (context.activity.text ?? "").trim().toLowerCase();

    if (text === "!policy" || text === "/policy") {
      await context.sendActivity(this.buildPolicySummaryCard());
      return;
    }

    if (text === "!report" || text === "/report") {
      await context.sendActivity(this.buildReportCard());
      return;
    }
  }

  /** Adaptive card showing the current policy summary */
  private buildPolicySummaryCard(): ReturnType<typeof MessageFactory.attachment> {
    const card = {
      $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
      type: "AdaptiveCard",
      version: "1.5",
      body: [
        {
          type: "TextBlock",
          text: "📋 Current Compliance Policy",
          weight: "Bolder",
          size: "Medium",
        },
        {
          type: "TextBlock",
          text: "Your organization has an active KeyboardGuard policy that:\n\n• Blocks profanity and hate speech\n• Warns on insensitive language\n• Detects PII (credit cards, SSNs)\n• Suggests inclusive alternatives",
          wrap: true,
        },
        {
          type: "TextBlock",
          text: "Contact your IT admin to view or update policy rules.",
          wrap: true,
          isSubtle: true,
          size: "Small",
        },
      ],
      actions: [
        {
          type: "Action.OpenUrl",
          title: "Open Dashboard",
          url: "https://keyboardguard.example.com/dashboard",
        },
      ],
    };

    return MessageFactory.attachment({
      contentType: "application/vnd.microsoft.card.adaptive",
      content: card,
    });
  }

  /** Adaptive card with violation report link */
  private buildReportCard(): ReturnType<typeof MessageFactory.attachment> {
    const card = {
      $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
      type: "AdaptiveCard",
      version: "1.5",
      body: [
        {
          type: "TextBlock",
          text: "📊 Compliance Report",
          weight: "Bolder",
          size: "Medium",
        },
        {
          type: "TextBlock",
          text: "Open the admin dashboard for detailed violation analytics, trends, and exportable reports.",
          wrap: true,
        },
      ],
      actions: [
        {
          type: "Action.OpenUrl",
          title: "View Report",
          url: "https://keyboardguard.example.com/dashboard/reports",
        },
      ],
    };

    return MessageFactory.attachment({
      contentType: "application/vnd.microsoft.card.adaptive",
      content: card,
    });
  }
}
