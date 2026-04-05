import express from "express";
import { BotFrameworkAdapter } from "botbuilder";
import { ComplianceBot } from "./complianceBot.js";

const adapter = new BotFrameworkAdapter({
  appId: process.env["MICROSOFT_APP_ID"],
  appPassword: process.env["MICROSOFT_APP_PASSWORD"],
});

adapter.onTurnError = async (context, error) => {
  console.error("[TeamsBot] Error:", error);
  await context.sendActivity("Something went wrong. Please try again.");
};

const bot = new ComplianceBot();
const app = express();
app.use(express.json());

app.post("/api/messages", (req, res) => {
  adapter.processActivity(req, res, async (context) => {
    await bot.run(context);
  });
});

app.get("/health", (_req, res) => {
  res.json({ status: "ok", ts: new Date().toISOString() });
});

const port = Number(process.env["PORT"] ?? 3978);
app.listen(port, () => {
  console.log(`KeyboardGuard Teams bot listening on port ${port}`);
});
