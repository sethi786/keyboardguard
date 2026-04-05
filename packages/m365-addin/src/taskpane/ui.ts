/**
 * Task pane UI rendering for KeyboardGuard.
 * Renders violation list into the task pane DOM.
 */

import type { EvalResult, Violation } from "@keyboardguard/shared";

/** Render the evaluation result into the task pane */
export function renderViolations(result: EvalResult): void {
  const container = document.getElementById("kg-violations");
  if (!container) return;

  container.innerHTML = "";

  if (!result.has_warnings) {
    container.innerHTML = `
      <div class="kg-status kg-ok">
        <span class="kg-icon">✓</span>
        <span>Message looks good</span>
      </div>`;
    return;
  }

  const header = document.createElement("div");
  header.className = `kg-status ${result.should_block ? "kg-block" : "kg-warn"}`;
  header.innerHTML = `
    <span class="kg-icon">${result.should_block ? "✕" : "⚠"}</span>
    <span>${result.should_block ? "Send blocked" : "Warnings found"} — ${result.violations.length} issue${result.violations.length > 1 ? "s" : ""}</span>`;
  container.appendChild(header);

  const list = document.createElement("ul");
  list.className = "kg-violation-list";

  for (const v of result.violations) {
    list.appendChild(renderViolationItem(v));
  }

  container.appendChild(list);
}

function renderViolationItem(v: Violation): HTMLLIElement {
  const li = document.createElement("li");
  li.className = `kg-violation-item kg-severity-${v.severity}`;

  const badge = document.createElement("span");
  badge.className = "kg-badge";
  badge.textContent = v.severity.toUpperCase();

  const category = document.createElement("span");
  category.className = "kg-category";
  category.textContent = v.category;

  li.appendChild(badge);
  li.appendChild(category);

  if (v.suggestion) {
    const suggestion = document.createElement("p");
    suggestion.className = "kg-suggestion";
    suggestion.textContent = `Try: "${v.suggestion}"`;
    li.appendChild(suggestion);
  }

  return li;
}

/** Inject CSS into the task pane document */
export function injectStyles(): void {
  const style = document.createElement("style");
  style.textContent = `
    .kg-status { display: flex; align-items: center; gap: 8px; padding: 8px 12px;
                 border-radius: 4px; font-weight: 600; margin-bottom: 8px; }
    .kg-ok     { background: #d4edda; color: #155724; }
    .kg-warn   { background: #fff3cd; color: #856404; }
    .kg-block  { background: #f8d7da; color: #721c24; }
    .kg-icon   { font-size: 18px; }
    .kg-violation-list { list-style: none; margin: 0; padding: 0; }
    .kg-violation-item { padding: 8px 12px; border-left: 4px solid #ccc;
                         margin-bottom: 6px; border-radius: 0 4px 4px 0; }
    .kg-severity-block { border-left-color: #dc3545; background: #fff5f5; }
    .kg-severity-warn  { border-left-color: #ffc107; background: #fffdf0; }
    .kg-severity-log   { border-left-color: #6c757d; background: #f8f9fa; }
    .kg-badge    { font-size: 10px; font-weight: 700; letter-spacing: 0.5px;
                   padding: 2px 6px; border-radius: 3px; background: #dee2e6;
                   margin-right: 6px; }
    .kg-category { font-size: 13px; color: #495057; }
    .kg-suggestion { font-size: 12px; color: #28a745; margin: 4px 0 0;
                     font-style: italic; }
  `;
  document.head.appendChild(style);
}
