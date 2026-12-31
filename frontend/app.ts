interface AcDetail {
  ac_id: string;
  criterion_text: string;
  status: "PASS" | "FAIL_AC" | "HARNESS_ERROR" | "NEEDS_HUMAN_QA";
  generated_test: string | null;
  logs: string;
  sandbox_meta?: {
    sandbox_id?: string;
    sandbox_mode?: string;
    exit_code?: number;
    sandbox_ms?: number;
  };
}

interface GraphNode {
  id: string;
  label: string;
  type: string;
  file: string;
  is_modified: boolean;
  is_sensitive: boolean;
  is_impacted: boolean;
}

interface GraphEdge {
  source: string;
  target: string;
  kind: string;
}

interface GraphResult {
  ast_mode: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

interface ScopeFinding {
  file_path: string;
  classification: "IN_SCOPE" | "INDIRECT_SENSITIVE" | "OUT_OF_SCOPE_SENSITIVE";
  reachable_from_domain: boolean;
  matched_policy_rule: string | null;
}

interface SignedReceipt {
  receipt_id: string;
  schema_version: string;
  generated_at: string;
  provenance: {
    repository: string;
    pull_request_ref: string;
    head_commit_sha: string;
    base_commit_sha?: string;
    ticket_source: string;
    ticket_ref: string;
    detected_languages: string[];
    adapter_used: string;
    policy_version: string;
    policy_hash: string;
  };
  parameters: {
    "1_acceptance_verification": {
      verification_mode: string;
      blind_prompt_hash: string;
      summary_counts: {
        pass: number;
        fail_ac: number;
        harness_error: number;
        needs_human_qa: number;
      };
      items: Array<{
        ac_id: string;
        status: string;
        evidence_hash: string;
        summary: string;
      }>;
    };
    "2_blast_radius": {
      ast_mode: string;
      modified_symbols_count: number;
      upstream_impacted_count: number;
      impacted_nodes: string[];
      graph_hash: string;
    };
    "3_scope_compliance": {
      status: "CLEAR" | "WARNING" | "VIOLATION";
      out_of_scope_sensitive_count: number;
      indirect_sensitive_count: number;
      findings: ScopeFinding[];
    };
    "4_gate_decision": {
      decision: "BLOCKED" | "NEEDS_HUMAN_QA" | "READY_FOR_QA";
      rule_evaluations: Array<{
        rule_id: string;
        outcome: string;
        reason: string;
      }>;
    };
  };
  pm_summary: string;
  integrity: {
    canonicalization: string;
    payload_hash: string;
    signature_algorithm: string;
    signature: string;
  };
}

interface AnalyzeResponse {
  run_id: string;
  receipt: SignedReceipt;
  graph: GraphResult | null;
  ac_details: AcDetail[];
  cached?: boolean;
}

interface AuditRunSummary {
  receipt_id: string;
  repository: string;
  pull_request_ref: string;
  head_commit_sha: string;
  adapter_used: string;
  decision: "BLOCKED" | "NEEDS_HUMAN_QA" | "READY_FOR_QA";
  created_at: string;
}

interface HealthResponse {
  status: string;
  service: string;
  sandbox?: {
    active_mode: string;
    docker_ready: boolean;
  };
}

const API_BASE: string = (
  (import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_BASE ??
  "http://127.0.0.1:8000"
).replace(/\/$/, "");

// DOM Elements
const healthDot = document.getElementById("health-dot");
const healthStatusPill = document.getElementById("health-status-pill");

const form = document.getElementById("pr-command-form") as HTMLFormElement;
const urlInput = document.getElementById("pr-url-input") as HTMLInputElement;
const runVerifyBtn = document.getElementById("run-verify-btn") as HTMLButtonElement;
const runVerifyLabel = document.getElementById("run-verify-label")!;

const ticketSourceSelect = document.getElementById("ticket-source-select") as HTMLSelectElement | null;
const ticketRefInput = document.getElementById("ticket-ref-input") as HTMLInputElement | null;
const domainHintInput = document.getElementById("domain-hint-input") as HTMLInputElement | null;
const ticketAcInput = document.getElementById("ticket-ac-input") as HTMLTextAreaElement | null;
const inlinePolicyInput = document.getElementById("inline-policy-input") as HTMLTextAreaElement | null;
const executeTestsCheckbox = document.getElementById("execute-tests-checkbox") as HTMLInputElement | null;

const errorBanner = document.getElementById("live-error-banner") as HTMLElement | null;
const errorText = document.getElementById("live-error-text");
const errorCloseBtn = document.getElementById("live-error-close");

const nodes = document.querySelectorAll<HTMLElement>(".pipeline-node");
const card = (
  document.getElementById("scorecard-article") ??
  document.querySelector<HTMLElement>('article[data-component-id="card-elevated"]')
) as HTMLElement | null;

const verdictBadge = document.getElementById("verdict-badge")!;
const verdictIcon = document.getElementById("verdict-icon")!;
const verdictLabel = document.getElementById("verdict-label")!;
const prMetaTag = document.getElementById("pr-meta-tag")!;
const scorecardTitle = document.getElementById("scorecard-title")!;
const rootCauseSummary = document.getElementById("root-cause-summary")!;
const riskScoreValue = document.getElementById("risk-score-value")!;
const riskScoreBar = document.getElementById("risk-score-bar") as HTMLElement;
const riskTierLabel = document.getElementById("risk-tier-label")!;

const receiptStrip = document.getElementById("receipt-strip") as HTMLElement | null;
const receiptAcSummary = document.getElementById("receipt-ac-summary");
const receiptBlastSummary = document.getElementById("receipt-blast-summary");
const receiptScopeSummary = document.getElementById("receipt-scope-summary");
const receiptHashPreview = document.getElementById("receipt-hash-preview");
const verifyCurrentReceiptBtn = document.getElementById("verify-current-receipt-btn") as HTMLButtonElement | null;
const downloadReceiptBtn = document.getElementById("download-receipt-btn") as HTMLButtonElement | null;

const inspectorTabs = document.querySelectorAll<HTMLButtonElement>(".inspector-tab");
const panelAc = document.getElementById("panel-ac") as HTMLElement;
const panelBlast = document.getElementById("panel-blast") as HTMLElement;
const panelScope = document.getElementById("panel-scope") as HTMLElement;
const panelPolicy = document.getElementById("panel-policy") as HTMLElement;

const acChipsBar = document.getElementById("ac-chips-bar") as HTMLElement | null;
const testFilename = document.getElementById("test-filename")!;
const sandboxId = document.getElementById("sandbox-id")!;
const traceStatusTag = document.getElementById("trace-status-tag")!;
const traceIcon = document.getElementById("trace-icon")!;
const testCodePane = document.querySelector<HTMLElement>("#test-code-pane code")!;
const traceCodePane = document.querySelector<HTMLElement>("#trace-code-pane code")!;
const copyBtn = document.getElementById("copy-repro-btn") as HTMLButtonElement | null;
const copyLabel = document.getElementById("copy-repro-label")!;

let currentReproCmd = "pytest --tb=short";
let currentRunData: AnalyzeResponse | null = null;
let selectedAcIndex = -1; // -1 means "All ACs"

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showError(message: string): void {
  if (!errorBanner || !errorText) return;
  errorText.textContent = message;
  errorBanner.hidden = false;
}

function clearError(): void {
  if (!errorBanner) return;
  errorBanner.hidden = true;
}

if (errorCloseBtn) {
  errorCloseBtn.addEventListener("click", clearError);
}

function setLoadingState(loading: boolean): void {
  runVerifyBtn.disabled = loading;
  runVerifyBtn.style.opacity = loading ? "0.7" : "1";
  runVerifyLabel.textContent = loading ? "Verifying..." : "Verify Pull Request";
}

function setPipelineLoading(): void {
  nodes.forEach((node) => {
    node.classList.remove("border-light-primary");
    node.classList.add("border-light-outline-variant", "opacity-60");
    const icon = node.querySelector<HTMLElement>(".material-symbols-outlined")!;
    icon.textContent = "progress_activity";
    icon.className = "material-symbols-outlined text-title-md text-light-primary gk-spin";
    node.querySelector<HTMLElement>(".tabular-nums")!.textContent = "...";
  });
}

function setPipelineComplete(labels: [string, string, string, string], isError = false): void {
  nodes.forEach((node, idx) => {
    node.classList.remove("border-light-outline-variant", "opacity-60");
    node.classList.add(isError ? "border-light-error" : "border-light-primary");
    const icon = node.querySelector<HTMLElement>(".material-symbols-outlined")!;
    icon.className = `material-symbols-outlined text-title-md ${isError ? "text-light-error" : "text-light-primary"}`;
    icon.textContent = isError ? "error" : "check_circle";
    node.querySelector<HTMLElement>(".tabular-nums")!.textContent = labels[idx];
  });
}

function animateScore(target: number): void {
  const start = parseInt(riskScoreValue.textContent ?? "0", 10) || 0;
  const duration = 500;
  const startTime = performance.now();
  function tick(now: number): void {
    const p = Math.min((now - startTime) / duration, 1);
    const eased = 1 - Math.pow(1 - p, 3);
    riskScoreValue.textContent = String(Math.round(start + (target - start) * eased));
    if (p < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

function applyVerdictTone(tone: "pass" | "warn" | "block"): void {
  if (tone === "pass") {
    if (card) card.style.borderColor = "#2A4900";
    verdictBadge.className =
      "inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded-full bg-light-secondary-container text-light-on-secondary-container border border-light-primary";
    verdictIcon.textContent = "verified";
    riskScoreValue.className =
      "font-headline text-display-lg-mobile md:text-display-lg text-light-primary tabular-nums";
    riskScoreBar.className = "h-full bg-light-primary";
    riskTierLabel.className = "font-mono text-mono-sm text-light-primary";
    traceStatusTag.className = "font-mono text-mono-sm text-dark-primary";
    traceIcon.className = "material-symbols-outlined text-label-lg text-dark-primary";
    traceIcon.textContent = "check_circle";
  } else if (tone === "warn") {
    if (card) card.style.borderColor = "#C2410C";
    verdictBadge.className =
      "inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded-full bg-light-surface-container text-accent-rust border border-accent-rust";
    verdictIcon.textContent = "person_search";
    riskScoreValue.className =
      "font-headline text-display-lg-mobile md:text-display-lg text-accent-rust tabular-nums";
    riskScoreBar.className = "h-full bg-accent-rust";
    riskTierLabel.className = "font-mono text-mono-sm text-accent-rust";
    traceStatusTag.className = "font-mono text-mono-sm text-dark-tertiary";
    traceIcon.className = "material-symbols-outlined text-label-lg text-dark-tertiary";
    traceIcon.textContent = "info";
  } else {
    if (card) card.style.borderColor = "#a21e1eff";
    verdictBadge.className =
      "inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded-full bg-light-error-container text-light-on-error-container border border-light-error";
    verdictIcon.textContent = "block";
    riskScoreValue.className =
      "font-headline text-display-lg-mobile md:text-display-lg text-light-error tabular-nums";
    riskScoreBar.className = "h-full bg-light-error";
    riskTierLabel.className = "font-mono text-mono-sm text-light-error";
    traceStatusTag.className = "font-mono text-mono-sm text-dark-error";
    traceIcon.className = "material-symbols-outlined text-label-lg text-dark-error";
    traceIcon.textContent = "bug_report";
  }
}

function switchTab(tabName: "ac" | "blast" | "scope" | "policy"): void {
  inspectorTabs.forEach((btn) => {
    const active = btn.getAttribute("data-tab") === tabName;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.className = active
      ? "inspector-tab px-gutter-md py-gutter-xs rounded font-label text-label-sm bg-light-surface-container-lowest text-light-on-surface border border-light-primary"
      : "inspector-tab px-gutter-md py-gutter-xs rounded font-label text-label-sm bg-light-surface-container-low text-light-on-surface-variant border border-light-outline-variant hover:border-light-outline";
  });

  panelAc.hidden = tabName !== "ac";
  panelBlast.hidden = tabName !== "blast";
  panelScope.hidden = tabName !== "scope";
  panelPolicy.hidden = tabName !== "policy";
}

inspectorTabs.forEach((btn) => {
  btn.addEventListener("click", () => {
    const tab = btn.getAttribute("data-tab") as "ac" | "blast" | "scope" | "policy" | null;
    if (tab) switchTab(tab);
  });
});

function renderAcCodeView(res: AnalyzeResponse, index: number): void {
  selectedAcIndex = index;
  const { receipt, ac_details } = res;
  const decision = receipt.parameters["4_gate_decision"].decision;

  // Update chip highlights
  if (acChipsBar) {
    acChipsBar.querySelectorAll<HTMLButtonElement>("[data-ac-index]").forEach((btn) => {
      const idx = Number(btn.getAttribute("data-ac-index"));
      const active = idx === index;
      btn.className = active
        ? "px-2.5 py-1 rounded font-mono text-mono-sm bg-light-surface-container-lowest text-light-on-surface border border-light-primary"
        : "px-2.5 py-1 rounded font-mono text-mono-sm bg-light-surface-container text-light-on-surface-variant border border-light-outline-variant hover:border-light-outline";
    });
  }

  if (ac_details.length === 0) {
    const items = receipt.parameters["1_acceptance_verification"].items;
    testFilename.textContent = "receipt_snapshot.py";
    sandboxId.textContent = `receipt://${receipt.receipt_id.slice(0, 12)}`;
    traceStatusTag.textContent = decision;
    currentReproCmd = "pytest --tb=short";
    testCodePane.innerHTML = escapeHtml(
      "# Loaded from stored receipt (raw test source not stored in summary cache)."
    );
    traceCodePane.innerHTML = escapeHtml(
      items.map((it) => `=== ${it.ac_id} [${it.status}] ===\n${it.summary}`).join("\n\n") ||
        receipt.pm_summary
    );
    return;
  }

  if (index === -1) {
    const firstWithTest = ac_details.find((a) => Boolean(a.generated_test)) ?? ac_details[0];
    const combinedTests = ac_details
      .filter((a) => a.generated_test)
      .map((a) => `# --- ${a.ac_id}: ${a.criterion_text} [${a.status}] ---\n${a.generated_test}`)
      .join("\n\n");
    const combinedLogs = ac_details
      .map((a) => `=== ${a.ac_id} [${a.status}] ===\n${a.logs}`)
      .join("\n\n");

    const fileLabel = firstWithTest
      ? `test_${firstWithTest.ac_id.toLowerCase().replace("-", "_")}.py`
      : "blind_spec_checks.py";
    const sbxMeta = firstWithTest?.sandbox_meta;

    testFilename.textContent = fileLabel;
    sandboxId.textContent = sbxMeta?.sandbox_id ?? `receipt://${receipt.receipt_id.slice(0, 12)}`;
    traceStatusTag.textContent =
      sbxMeta?.exit_code !== undefined ? `EXIT CODE ${sbxMeta.exit_code}` : decision;
    currentReproCmd = `pytest ${fileLabel} --tb=short`;
    testCodePane.innerHTML = escapeHtml(
      combinedTests || "# No executable pytest generated (routed to static / human QA)."
    );
    traceCodePane.innerHTML = escapeHtml(combinedLogs || receipt.pm_summary);
    return;
  }

  const item = ac_details[index];
  if (!item) return;
  const fileLabel = `test_${item.ac_id.toLowerCase().replace("-", "_")}.py`;
  testFilename.textContent = fileLabel;
  sandboxId.textContent =
    item.sandbox_meta?.sandbox_id ?? `receipt://${receipt.receipt_id.slice(0, 12)}`;
  traceStatusTag.textContent =
    item.sandbox_meta?.exit_code !== undefined
      ? `EXIT CODE ${item.sandbox_meta.exit_code}`
      : item.status;
  currentReproCmd = `pytest ${fileLabel} --tb=short`;
  testCodePane.innerHTML = escapeHtml(
    item.generated_test || `# ${item.ac_id} classified as ${item.status} (no pytest generated).`
  );
  traceCodePane.innerHTML = escapeHtml(`=== ${item.ac_id} [${item.status}] ===\n${item.logs}`);
}

function renderBlastTab(receipt: SignedReceipt, graph: GraphResult | null): void {
  const blast = receipt.parameters["2_blast_radius"];
  const impactedHtml =
    blast.impacted_nodes.length > 0
      ? blast.impacted_nodes
          .map(
            (nodeId) =>
              `<span class="px-2 py-0.5 rounded bg-light-error-container text-light-on-error-container border border-light-error font-mono text-mono-sm">${escapeHtml(nodeId)}</span>`
          )
          .join("")
      : `<span class="font-mono text-mono-sm text-light-on-surface-variant">No upstream callers impacted within AST traversal depth.</span>`;

  const modifiedNodes = (graph?.nodes ?? []).filter((n) => n.is_modified);
  const modifiedHtml =
    modifiedNodes.length > 0
      ? modifiedNodes
          .map(
            (n) =>
              `<span class="px-2 py-0.5 rounded bg-light-secondary-container text-light-on-secondary-container border border-light-primary font-mono text-mono-sm">${escapeHtml(n.id)}</span>`
          )
          .join("")
      : `<span class="font-mono text-mono-sm text-light-on-surface-variant">Modified symbols count: ${blast.modified_symbols_count}</span>`;

  const edgesSample = (graph?.edges ?? []).slice(0, 25);
  const edgesHtml =
    edgesSample.length > 0
      ? edgesSample
          .map(
            (e) =>
              `<div class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(e.source)} <span class="text-light-primary">→</span> ${escapeHtml(e.target)}</div>`
          )
          .join("")
      : `<div class="font-mono text-mono-sm text-light-on-surface-variant">No cross-function call edges extracted in fetched files.</div>`;

  panelBlast.innerHTML = `
    <div class="grid grid-cols-1 md:grid-cols-3 gap-gutter-md">
      <div class="p-gutter-md rounded bg-light-surface-container-low border border-light-outline-variant">
        <div class="font-label text-label-sm text-light-on-surface-variant">AST Engine</div>
        <div class="font-mono text-mono-md text-light-on-surface">${escapeHtml(blast.ast_mode)}</div>
      </div>
      <div class="p-gutter-md rounded bg-light-surface-container-low border border-light-outline-variant">
        <div class="font-label text-label-sm text-light-on-surface-variant">Modified Symbols</div>
        <div class="font-headline text-title-lg text-light-primary tabular-nums">${blast.modified_symbols_count}</div>
      </div>
      <div class="p-gutter-md rounded bg-light-surface-container-low border border-light-outline-variant">
        <div class="font-label text-label-sm text-light-on-surface-variant">Upstream Impacted</div>
        <div class="font-headline text-title-lg text-accent-rust tabular-nums">${blast.upstream_impacted_count}</div>
      </div>
    </div>
    <div class="flex flex-col gap-gutter-xs">
      <div class="font-label text-label-sm text-light-on-surface">Modified Symbols</div>
      <div class="flex flex-wrap gap-gutter-xs">${modifiedHtml}</div>
    </div>
    <div class="flex flex-col gap-gutter-xs">
      <div class="font-label text-label-sm text-light-on-surface">Upstream Impacted Callers</div>
      <div class="flex flex-wrap gap-gutter-xs">${impactedHtml}</div>
    </div>
    <div class="flex flex-col gap-gutter-xs">
      <div class="font-label text-label-sm text-light-on-surface">Call Graph Edges (${graph?.edges.length ?? 0} total)</div>
      <div class="p-gutter-md rounded bg-light-surface-container-low border border-light-outline-variant max-h-48 overflow-y-auto flex flex-col gap-1">${edgesHtml}</div>
    </div>
  `;
}

function renderScopeTab(receipt: SignedReceipt): void {
  const scope = receipt.parameters["3_scope_compliance"];
  const rows =
    scope.findings.length > 0
      ? scope.findings
          .map((f) => {
            const badgeClass =
              f.classification === "OUT_OF_SCOPE_SENSITIVE"
                ? "bg-light-error-container text-light-on-error-container border-light-error"
                : f.classification === "INDIRECT_SENSITIVE"
                  ? "bg-light-surface-container text-accent-rust border-accent-rust"
                  : "bg-light-secondary-container text-light-on-secondary-container border-light-primary";
            return `
              <div class="p-gutter-sm rounded border border-light-outline-variant bg-light-surface-container-low flex flex-wrap items-center justify-between gap-gutter-sm">
                <span class="font-mono text-mono-sm text-light-on-surface">${escapeHtml(f.file_path)}</span>
                <div class="flex items-center gap-gutter-sm">
                  <span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(f.matched_policy_rule ?? "default")}</span>
                  <span class="px-2 py-0.5 rounded border font-mono text-mono-sm ${badgeClass}">${escapeHtml(f.classification)}</span>
                </div>
              </div>`;
          })
          .join("")
      : `<p class="font-mono text-mono-sm text-light-on-surface-variant">No modified files recorded.</p>`;

  panelScope.innerHTML = `
    <div class="flex flex-wrap items-center gap-gutter-md font-mono text-mono-sm">
      <span>Overall Status: <strong>${escapeHtml(scope.status)}</strong></span>
      <span>Out-of-Scope Sensitive: <strong>${scope.out_of_scope_sensitive_count}</strong></span>
      <span>Indirect Sensitive: <strong>${scope.indirect_sensitive_count}</strong></span>
    </div>
    <div class="flex flex-col gap-gutter-xs">${rows}</div>
  `;
}

function renderPolicyTab(receipt: SignedReceipt): void {
  const gate = receipt.parameters["4_gate_decision"];
  const rulesHtml = gate.rule_evaluations
    .map((r) => {
      const tone =
        r.outcome === "PASS"
          ? "bg-light-secondary-container text-light-on-secondary-container border-light-primary"
          : r.outcome === "WARN"
            ? "bg-light-surface-container text-accent-rust border-accent-rust"
            : "bg-light-error-container text-light-on-error-container border-light-error";
      return `
        <div class="p-gutter-sm rounded border border-light-outline-variant bg-light-surface-container-low flex flex-col sm:flex-row sm:items-center justify-between gap-gutter-sm">
          <div>
            <div class="font-mono text-mono-sm text-light-on-surface">${escapeHtml(r.rule_id)}</div>
            <div class="font-body text-body-md text-light-on-surface-variant">${escapeHtml(r.reason)}</div>
          </div>
          <span class="px-2 py-0.5 rounded border font-mono text-mono-sm shrink-0 ${tone}">${escapeHtml(r.outcome)}</span>
        </div>`;
    })
    .join("");

  panelPolicy.innerHTML = `
    <div class="flex flex-col gap-gutter-xs">${rulesHtml}</div>
    <div class="p-gutter-md rounded bg-light-surface-container-low border border-light-outline-variant font-mono text-mono-sm text-light-on-surface-variant flex flex-col gap-1">
      <div>Policy Version: ${escapeHtml(receipt.provenance.policy_version)} · Policy Hash: ${escapeHtml(receipt.provenance.policy_hash.slice(0, 16))}…</div>
      <div>Blind Prompt Hash: ${escapeHtml(receipt.parameters["1_acceptance_verification"].blind_prompt_hash.slice(0, 16))}…</div>
      <div>Payload Hash (${escapeHtml(receipt.integrity.signature_algorithm)}): ${escapeHtml(receipt.integrity.payload_hash)}</div>
    </div>
  `;
}

function renderLiveAnalysis(res: AnalyzeResponse): void {
  currentRunData = res;
  const { receipt, graph, ac_details } = res;
  const p1 = receipt.parameters["1_acceptance_verification"];
  const p2 = receipt.parameters["2_blast_radius"];
  const p3 = receipt.parameters["3_scope_compliance"];
  const p4 = receipt.parameters["4_gate_decision"];

  const counts = p1.summary_counts;
  const totalAcs =
    counts.pass + counts.fail_ac + counts.harness_error + counts.needs_human_qa;
  const passPct = totalAcs > 0 ? Math.round((counts.pass / totalAcs) * 100) : 0;

  const decision = p4.decision;
  const tone: "pass" | "warn" | "block" =
    decision === "READY_FOR_QA" ? "pass" : decision === "NEEDS_HUMAN_QA" ? "warn" : "block";

  applyVerdictTone(tone);
  verdictLabel.textContent = decision.replace(/_/g, " ");
  prMetaTag.textContent = `${receipt.provenance.repository} · PR #${receipt.provenance.pull_request_ref} · ${receipt.provenance.adapter_used}${res.cached ? " · cached" : ""}`;

  const failedReasons = p4.rule_evaluations
    .filter((r) => r.outcome !== "PASS")
    .map((r) => r.reason);
  scorecardTitle.textContent =
    failedReasons[0] ?? `${receipt.provenance.ticket_ref} verified cleanly`;
  rootCauseSummary.textContent = receipt.pm_summary;

  document.getElementById("score-metric-unit")!.textContent = `% (${counts.pass}/${totalAcs})`;
  riskScoreBar.style.width = `${passPct}%`;
  animateScore(passPct);
  riskTierLabel.textContent = `SCOPE: ${p3.status}`;

  // Receipt summary strip
  if (receiptStrip) {
    receiptStrip.hidden = false;
    if (receiptAcSummary) {
      receiptAcSummary.textContent = `ACs: ${counts.pass} pass · ${counts.fail_ac} fail · ${counts.harness_error} err · ${counts.needs_human_qa} QA`;
    }
    if (receiptBlastSummary) {
      receiptBlastSummary.textContent = `Blast: ${p2.upstream_impacted_count} impacted (${p2.ast_mode})`;
    }
    if (receiptScopeSummary) {
      receiptScopeSummary.textContent = `Scope: ${p3.status}`;
    }
    if (receiptHashPreview) {
      receiptHashPreview.textContent = `Hash: ${receipt.integrity.payload_hash.slice(0, 12)}…`;
      receiptHashPreview.title = `${receipt.integrity.signature_algorithm}: ${receipt.integrity.payload_hash}`;
    }
    if (verifyCurrentReceiptBtn) {
      verifyCurrentReceiptBtn.textContent = "Verify Signature";
    }
  }

  // AC selector chips
  if (acChipsBar) {
    if (ac_details.length > 0) {
      acChipsBar.hidden = false;
      const allBtn = `<button type="button" data-ac-index="-1" class="px-2.5 py-1 rounded font-mono text-mono-sm bg-light-surface-container-lowest text-light-on-surface border border-light-primary">All (${ac_details.length})</button>`;
      const itemBtns = ac_details
        .map(
          (ac, idx) =>
            `<button type="button" data-ac-index="${idx}" class="px-2.5 py-1 rounded font-mono text-mono-sm bg-light-surface-container text-light-on-surface-variant border border-light-outline-variant hover:border-light-outline">${escapeHtml(ac.ac_id)} · ${escapeHtml(ac.status)}</button>`
        )
        .join("");
      acChipsBar.innerHTML = allBtn + itemBtns;
      acChipsBar.querySelectorAll<HTMLButtonElement>("[data-ac-index]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const idx = Number(btn.getAttribute("data-ac-index"));
          if (currentRunData) renderAcCodeView(currentRunData, idx);
        });
      });
    } else {
      acChipsBar.hidden = true;
      acChipsBar.innerHTML = "";
    }
  }

  renderAcCodeView(res, -1);
  renderBlastTab(receipt, graph);
  renderScopeTab(receipt);
  renderPolicyTab(receipt);

  const totalSandboxMs = ac_details.reduce(
    (acc, item) => acc + (item.sandbox_meta?.sandbox_ms ?? 0),
    0
  );
  setPipelineComplete([
    `${p2.modified_symbols_count} sym`,
    `${p2.upstream_impacted_count} imp`,
    `${totalAcs} ACs`,
    totalSandboxMs > 0 ? `${totalSandboxMs}ms` : p3.status,
  ]);
}

async function runLivePipeline(prUrl: string): Promise<void> {
  clearError();

  let parsedInlinePolicy: Record<string, unknown> | null = null;
  const rawPolicyText = inlinePolicyInput?.value.trim() ?? "";
  if (rawPolicyText) {
    try {
      parsedInlinePolicy = JSON.parse(rawPolicyText);
    } catch {
      showError("Inline Policy JSON is not valid JSON.");
      return;
    }
  }

  setPipelineLoading();
  setLoadingState(true);

  const rawAcs = (ticketAcInput?.value ?? "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const payload = {
    pr_url: prUrl,
    ticket_source: ticketSourceSelect?.value ?? "manual",
    ticket_ref: ticketRefInput?.value.trim() ?? "",
    domain_hint: domainHintInput?.value.trim() ?? "",
    acceptance_criteria: rawAcs,
    inline_policy: parsedInlinePolicy,
    execute_tests: executeTestsCheckbox ? executeTestsCheckbox.checked : true,
  };

  try {
    const res = await fetch(`${API_BASE}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      let detail = `Backend returned HTTP ${res.status}`;
      try {
        const errBody = await res.json();
        if (errBody?.detail) detail = String(errBody.detail);
      } catch {
        // ignore JSON parse failure
      }
      throw new Error(detail);
    }

    const data: AnalyzeResponse = await res.json();
    renderLiveAnalysis(data);
    void loadAuditHistory();
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to verify Pull Request.";
    showError(msg);
    setPipelineComplete(["ERR", "ERR", "ERR", "ERR"], true);
  } finally {
    setLoadingState(false);
  }
}

async function loadRunById(runId: string): Promise<void> {
  clearError();
  try {
    const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}`);
    if (!res.ok) throw new Error(`Failed to load run (${res.status})`);
    const data: AnalyzeResponse = await res.json();
    urlInput.value = `https://github.com/${data.receipt.provenance.repository}/pull/${data.receipt.provenance.pull_request_ref}`;
    renderLiveAnalysis(data);
    card?.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    showError(err instanceof Error ? err.message : "Could not load stored run.");
  }
}

form.addEventListener("submit", (e: Event) => {
  e.preventDefault();
  const val = urlInput.value.trim();
  if (!val) {
    showError("Please enter a GitHub Pull Request URL.");
    return;
  }
  void runLivePipeline(val);
});

if (copyBtn) {
  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(currentReproCmd);
      copyLabel.textContent = "Copied!";
      setTimeout(() => (copyLabel.textContent = "Copy repro"), 1400);
    } catch {
      copyLabel.textContent = "Copy failed";
      setTimeout(() => (copyLabel.textContent = "Copy repro"), 1400);
    }
  });
}

if (verifyCurrentReceiptBtn) {
  verifyCurrentReceiptBtn.addEventListener("click", async () => {
    if (!currentRunData) return;
    verifyCurrentReceiptBtn.textContent = "Verifying...";
    try {
      const res = await fetch(
        `${API_BASE}/api/receipts/${encodeURIComponent(currentRunData.receipt.receipt_id)}/verify`
      );
      const data: { valid: boolean; status: string } = await res.json();
      verifyCurrentReceiptBtn.textContent = data.valid ? "Valid ✓" : "Tampered ✗";
    } catch {
      verifyCurrentReceiptBtn.textContent = "Verify Error";
    }
  });
}

if (downloadReceiptBtn) {
  downloadReceiptBtn.addEventListener("click", () => {
    if (!currentRunData) return;
    const blob = new Blob([JSON.stringify(currentRunData.receipt, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `gatekeeper-receipt-${currentRunData.receipt.receipt_id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
}

const themeBtn = document.getElementById("theme-toggle-btn");
const themeIcon = document.getElementById("theme-toggle-icon");

function applyTheme(isDark: boolean): void {
  document.documentElement.classList.toggle("dark", isDark);
  if (themeIcon) themeIcon.textContent = isDark ? "light_mode" : "dark_mode";
  localStorage.setItem("gk-theme", isDark ? "dark" : "light");
}

const savedTheme = localStorage.getItem("gk-theme");
if (savedTheme === "dark") applyTheme(true);

if (themeBtn) {
  themeBtn.addEventListener("click", () => {
    applyTheme(!document.documentElement.classList.contains("dark"));
  });
}

async function checkBackendHealth(): Promise<void> {
  if (!healthStatusPill || !healthDot) return;
  try {
    const res = await fetch(`${API_BASE}/health`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data: HealthResponse = await res.json();
    const sbxMode = data.sandbox?.active_mode ?? "ready";
    healthDot.className = "inline-block w-2 h-2 rounded-full bg-light-primary";
    healthStatusPill.textContent = `BACKEND LIVE · SANDBOX: ${sbxMode.toUpperCase()}`;
  } catch {
    healthDot.className = "inline-block w-2 h-2 rounded-full bg-light-error";
    healthStatusPill.textContent = "BACKEND OFFLINE · START UVICORN :8000";
  }
}

async function loadAuditHistory(): Promise<void> {
  const listEl = document.getElementById("audit-history-list");
  if (!listEl) return;

  try {
    const res = await fetch(`${API_BASE}/api/runs?limit=20`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data: { runs: AuditRunSummary[] } = await res.json();

    if (!data.runs || data.runs.length === 0) {
      listEl.innerHTML = `<p class="font-mono text-mono-sm text-light-on-surface-variant">No audits stored yet. Submit a PR above to create your first signed receipt.</p>`;
      return;
    }

    listEl.innerHTML = data.runs
      .map(
        (run) => `
        <div class="p-3 rounded border border-light-outline-variant bg-light-surface-container-low flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div class="font-mono text-mono-sm text-light-on-surface">${escapeHtml(run.repository)} · PR #${escapeHtml(String(run.pull_request_ref))}</div>
            <div class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(run.head_commit_sha.slice(0, 7))} · ${escapeHtml(run.adapter_used)}</div>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <span class="font-label text-label-sm px-2 py-0.5 rounded border border-light-outline-variant">${escapeHtml(run.decision)}</span>
            <button
              type="button"
              data-load-run-id="${escapeHtml(run.receipt_id)}"
              class="px-2 py-1 rounded border border-light-outline-variant font-mono text-mono-sm hover:border-light-primary transition-colors"
            >
              Inspect
            </button>
            <button
              type="button"
              data-verify-id="${escapeHtml(run.receipt_id)}"
              class="px-2 py-1 rounded border border-light-outline font-mono text-mono-sm hover:border-light-primary transition-colors"
            >
              Verify Signature
            </button>
          </div>
        </div>`
      )
      .join("");

    listEl.querySelectorAll<HTMLButtonElement>("[data-load-run-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.getAttribute("data-load-run-id");
        if (id) void loadRunById(id);
      });
    });

    listEl.querySelectorAll<HTMLButtonElement>("[data-verify-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-verify-id");
        if (!id) return;
        btn.textContent = "Verifying...";
        try {
          const verifyRes = await fetch(`${API_BASE}/api/receipts/${encodeURIComponent(id)}/verify`);
          const result: { receipt_id: string; valid: boolean } = await verifyRes.json();
          btn.textContent = result.valid ? "Valid ✓" : "Invalid ✗";
        } catch {
          btn.textContent = "Error";
        }
      });
    });
  } catch (err) {
    console.warn("Failed to load audit history:", err);
    listEl.innerHTML = `<p class="font-mono text-mono-sm text-light-on-surface-variant">Could not reach ${escapeHtml(API_BASE)}/api/runs.</p>`;
  }
}

const refreshHistoryBtn = document.getElementById("refresh-history-btn");
if (refreshHistoryBtn) {
  refreshHistoryBtn.addEventListener("click", () => {
    void loadAuditHistory();
  });
}

void checkBackendHealth();
void loadAuditHistory();
