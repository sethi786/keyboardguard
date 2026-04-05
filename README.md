# KeyboardGuard

Enterprise compliance keyboard for Microsoft 365 and Google Workspace. Blocks harmful, racist, and harassing language in real-time — before it is sent — while fostering an inclusive culture.

## How it works

1. Text is evaluated **entirely on-device** by the policy engine (Rust/WASM)
2. Violations trigger inline warnings or block submission
3. Only violation **metadata** (rule ID, severity, timestamp) is sent to the backend — no text ever leaves the device
4. Admins manage policies, view analytics, and export compliance reports from the dashboard

## Architecture

```
Client (browser ext / Office add-in / GWS add-on)
  └── Policy Engine (Rust → WASM, runs on-device)
        ├── Rule evaluator (wordlist, regex, ML category)
        ├── PII scanner (credit card, SSN, API keys)
        └── Suggestion engine (inclusive alternatives)

Backend (Node.js / Fastify)
  ├── Policy sync service (signed, versioned policy delivery)
  ├── Audit log (metadata only — no plaintext)
  └── Admin API (policy CRUD, analytics, org management)
```

## Packages

| Package | Description |
|---|---|
| `packages/policy-engine` | Rust core — rule evaluator, PII scanner, suggestions |
| `packages/shared` | Shared TypeScript types |
| `packages/backend` | Fastify API server |
| `packages/m365-addin` | Outlook/Word Office add-in |
| `packages/teams-app` | Microsoft Teams bot |
| `packages/browser-extension` | Chrome/Firefox MV3 extension |
| `packages/gws-addon` | Gmail/Docs/Chat Workspace add-on |
| `packages/admin-dashboard` | Next.js admin UI |

## Getting started

```bash
pnpm install
pnpm build

# Run policy engine tests
cd packages/policy-engine && cargo test

# Run backend
cd packages/backend && pnpm dev
```

## Privacy

- Raw keystrokes **never** leave the device
- Violation logs contain only: rule ID, severity, timestamp, hashed user ID
- GDPR/CCPA compliant — data residency options available
- SOC 2 Type II target

## Integration phases

1. **Phase 1** (complete) — Policy engine core + backend
2. **Phase 2** — M365 add-ins (Outlook, Word, Teams)
3. **Phase 3** — Browser extension (Chrome/Firefox)
4. **Phase 4** — Google Workspace add-ons (Gmail, Docs, Chat)
5. **Phase 5** — Admin dashboard
6. **Phase 6** — Mobile SDK (iOS/Android)
