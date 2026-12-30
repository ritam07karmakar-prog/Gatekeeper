interface PrPreset {
  url: string;
  verdict: "BLOCKED" | "PASSED";
  passed: boolean;
  meta: string;
  title: string;
  summary: string;
  score: number;
  tier: string;
  times: [string, string, string, string];
  reproCmd: string;
  testFile: string;
  sandboxId: string;
  exitTag: string;
  testCode: string;
  traceCode: string;
}

const PRESETS: Record<string, PrPreset> = {
  "104": {
    url: "https://github.com/acme/billing-core/pull/104",
    verdict: "BLOCKED",
    passed: false,
    meta: "acme/billing-core · PR #104 · python/pytest",
    title: "ZeroDivisionError in billing_prorate.py",
    summary:
      "Unchecked division by active_cycle_days crashes invoice proration when an AI-refactored upgrade happens on the same day as cancellation.",
    score: 88,
    tier: "CRITICAL",
    times: ["14ms", "38ms", "92ms", "142ms"],
    reproCmd: "pytest adversarial_pr_104_test.py --tb=short",
    testFile: "adversarial_pr_104_test.py",
    sandboxId: "sandbox://microvm-gk-8841",
    exitTag: "EXIT CODE 1",
    testCode: `<span class="text-dark-on-surface-variant">1</span>  <span class="text-dark-primary">import</span> pytest
<span class="text-dark-on-surface-variant">2</span>  <span class="text-dark-primary">from</span> billing.prorate <span class="text-dark-primary">import</span> calculate_credit
<span class="text-dark-on-surface-variant">3</span>
<span class="text-dark-on-surface-variant">4</span>  <span class="text-dark-tertiary">@pytest.mark.adversarial</span>
<span class="text-dark-on-surface-variant">5</span>  <span class="text-dark-primary">def</span> test_same_day_cycle_proration():
<span class="text-dark-on-surface-variant">6</span>      <span class="text-dark-on-surface-variant"># Edge case: 0-day billing cycle denominator</span>
<span class="text-dark-on-surface-variant">7</span>      result = calculate_credit(
<span class="text-dark-on-surface-variant">8</span>          plan_cents=<span class="text-dark-tertiary">4900</span>,
<span class="text-dark-on-surface-variant">9</span>          used_days=<span class="text-dark-tertiary">0</span>,
<span class="gk-line-fail"><span class="text-dark-on-surface-variant">10</span>         active_cycle_days=<span class="text-dark-tertiary">0</span>,</span>
<span class="text-dark-on-surface-variant">11</span>     )
<span class="text-dark-on-surface-variant">12</span>     <span class="text-dark-primary">assert</span> result == <span class="text-dark-tertiary">0</span>`,
    traceCode: `<span class="text-dark-on-surface-variant">$ pytest adversarial_pr_104_test.py --tb=short</span>
<span class="text-dark-error">FAILED adversarial_pr_104_test.py::test_same_day_cycle_proration</span>
______________________________________________________
billing/prorate.py:42: in calculate_credit
    daily_rate = plan_cents / active_cycle_days
<span class="text-dark-error">E   ZeroDivisionError: division by zero</span>
------------------------------------------------------
<span class="text-dark-tertiary">Gatekeeper Verdict:</span> 1 adversarial failure reproduced in 142ms.
Merge blocked before human code review.`,
  },
  "108": {
    url: "https://github.com/acme/auth-gateway/pull/108",
    verdict: "BLOCKED",
    passed: false,
    meta: "acme/auth-gateway · PR #108 · python/pytest",
    title: "Unsanitized f-string SQL query in user_lookup()",
    summary:
      "Interpolating the org_slug query parameter directly into raw SQL allows boolean tautology injection to dump tenant records.",
    score: 96,
    tier: "CRITICAL",
    times: ["11ms", "29ms", "84ms", "164ms"],
    reproCmd: "pytest adversarial_pr_108_sqli_test.py --tb=short",
    testFile: "adversarial_pr_108_sqli_test.py",
    sandboxId: "sandbox://microvm-gk-8904",
    exitTag: "EXIT CODE 1",
    testCode: `<span class="text-dark-on-surface-variant">1</span>  <span class="text-dark-primary">import</span> pytest
<span class="text-dark-on-surface-variant">2</span>  <span class="text-dark-primary">from</span> gateway.users <span class="text-dark-primary">import</span> find_tenant_admin
<span class="text-dark-on-surface-variant">3</span>
<span class="text-dark-on-surface-variant">4</span>  <span class="text-dark-tertiary">@pytest.mark.adversarial</span>
<span class="text-dark-on-surface-variant">5</span>  <span class="text-dark-primary">def</span> test_sqli_tautology_payload(seeded_db):
<span class="gk-line-fail"><span class="text-dark-on-surface-variant">6</span>      payload = <span class="text-dark-tertiary">"' OR '1'='1' --"</span></span>
<span class="text-dark-on-surface-variant">7</span>      rows = find_tenant_admin(seeded_db, org_slug=payload)
<span class="text-dark-on-surface-variant">8</span>      <span class="text-dark-primary">assert</span> len(rows) == <span class="text-dark-tertiary">0</span>`,
    traceCode: `<span class="text-dark-on-surface-variant">$ pytest adversarial_pr_108_sqli_test.py --tb=short</span>
<span class="text-dark-error">FAILED adversarial_pr_108_sqli_test.py::test_sqli_tautology_payload</span>
______________________________________________________
gateway/users.py:29: in find_tenant_admin
    cursor.execute(f"SELECT * FROM admins WHERE org = '{org_slug}'")
<span class="text-dark-error">E   AssertionError: expected 0 rows, got 14 cross-tenant rows</span>
------------------------------------------------------
<span class="text-dark-tertiary">Gatekeeper Verdict:</span> SQL injection exploit verified in 164ms.
Merge blocked before human code review.`,
  },
  "112": {
    url: "https://github.com/acme/edge-cache/pull/112",
    verdict: "PASSED",
    passed: true,
    meta: "acme/edge-cache · PR #112 · typescript/jest",
    title: "Atomic LRU eviction with bounded TTL jitter",
    summary:
      "All 14 adversarial concurrency and negative-TTL boundary tests executed cleanly inside the isolated sandbox with zero state leaks.",
    score: 12,
    tier: "LOW RISK",
    times: ["9ms", "24ms", "76ms", "118ms"],
    reproCmd: "npx jest adversarial_pr_112.test.ts",
    testFile: "adversarial_pr_112.test.ts",
    sandboxId: "sandbox://microvm-gk-8955",
    exitTag: "EXIT CODE 0",
    testCode: `<span class="text-dark-on-surface-variant">1</span>  <span class="text-dark-primary">import</span> { BoundedCache } <span class="text-dark-primary">from</span> <span class="text-dark-tertiary">'../src/cache'</span>;
<span class="text-dark-on-surface-variant">2</span>
<span class="text-dark-on-surface-variant">3</span>  test(<span class="text-dark-tertiary">'rejects negative TTL and zero-capacity writes'</span>, () =&gt; {
<span class="text-dark-on-surface-variant">4</span>    <span class="text-dark-primary">const</span> cache = <span class="text-dark-primary">new</span> BoundedCache({ maxEntries: <span class="text-dark-tertiary">0</span> });
<span class="text-dark-on-surface-variant">5</span>    cache.set(<span class="text-dark-tertiary">'k1'</span>, <span class="text-dark-tertiary">'v1'</span>, { ttlMs: <span class="text-dark-tertiary">-50</span> });
<span class="text-dark-on-surface-variant">6</span>    expect(cache.get(<span class="text-dark-tertiary">'k1'</span>)).toBeUndefined();
<span class="text-dark-on-surface-variant">7</span>    expect(cache.size).toBe(<span class="text-dark-tertiary">0</span>);
<span class="text-dark-on-surface-variant">8</span>  });`,
    traceCode: `<span class="text-dark-on-surface-variant">$ npx jest adversarial_pr_112.test.ts</span>
<span class="text-dark-primary">PASS</span> src/__tests__/adversarial_pr_112.test.ts (118ms)
  <span class="text-dark-primary">✓</span> rejects negative TTL and zero-capacity writes (4ms)
  <span class="text-dark-primary">✓</span> prevents stampede on concurrent expired key reads (19ms)
  <span class="text-dark-primary">✓</span> enforces maxEntries ceiling under burst load (22ms)

Test Suites: <span class="text-dark-primary">1 passed</span>, 1 total
<span class="text-dark-primary">Gatekeeper Verdict:</span> Safe for human review.`,
  },
};

const urlInput = document.getElementById("pr-url-input") as HTMLInputElement;
const form = document.getElementById("pr-command-form") as HTMLFormElement;
const presetButtons = document.querySelectorAll<HTMLButtonElement>(".preset-btn");
const nodes = document.querySelectorAll<HTMLElement>(".pipeline-node");
const card = document.querySelector<HTMLElement>('article[data-component-id="card-elevated"]')!;

const verdictBadge = document.getElementById("verdict-badge")!;
const verdictIcon = document.getElementById("verdict-icon")!;
const verdictLabel = document.getElementById("verdict-label")!;
const prMetaTag = document.getElementById("pr-meta-tag")!;
const scorecardTitle = document.getElementById("scorecard-title")!;
const rootCauseSummary = document.getElementById("root-cause-summary")!;
const riskScoreValue = document.getElementById("risk-score-value")!;
const riskScoreBar = document.getElementById("risk-score-bar") as HTMLElement;
const riskTierLabel = document.getElementById("risk-tier-label")!;
const testFilename = document.getElementById("test-filename")!;
const sandboxId = document.getElementById("sandbox-id")!;
const traceStatusTag = document.getElementById("trace-status-tag")!;
const traceIcon = document.getElementById("trace-icon")!;
const testCodePane = document.querySelector<HTMLElement>("#test-code-pane code")!;
const traceCodePane = document.querySelector<HTMLElement>("#trace-code-pane code")!;
const copyBtn = document.getElementById("copy-repro-btn") as HTMLButtonElement | null;
const copyLabel = document.getElementById("copy-repro-label")!;

let currentReproCmd: string = PRESETS["104"].reproCmd;
let activeTimers: ReturnType<typeof setTimeout>[] = [];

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

function renderScorecard(data: PrPreset): void {
  currentReproCmd = data.reproCmd;
  if (data.passed) {
    card.style.borderColor = "#2A4900";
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
  } else {
    card.style.borderColor = "#a21e1eff";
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

  verdictLabel.textContent = data.verdict;
  prMetaTag.textContent = data.meta;
  scorecardTitle.textContent = data.title;
  rootCauseSummary.textContent = data.summary;
  riskScoreBar.style.width = `${data.score}%`;
  animateScore(data.score);
  riskTierLabel.textContent = data.tier;
  testFilename.textContent = data.testFile;
  sandboxId.textContent = data.sandboxId;
  traceStatusTag.textContent = data.exitTag;
  testCodePane.innerHTML = data.testCode;
  traceCodePane.innerHTML = data.traceCode;
}

function runPipeline(id: string): void {
  activeTimers.forEach(clearTimeout);
  activeTimers = [];

  const data = PRESETS[id] || PRESETS["104"];
  urlInput.value = data.url;

  presetButtons.forEach((btn) => {
    const active = btn.getAttribute("data-preset") === id;
    btn.setAttribute("aria-pressed", active ? "true" : "false");
    btn.className = active
      ? "preset-btn inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded bg-light-surface-container-lowest text-light-on-surface border border-light-primary transition-colors duration-state-change ease-state-change"
      : "preset-btn inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded bg-light-surface-container text-light-on-surface-variant border border-light-outline-variant hover:border-light-outline hover:text-light-on-surface transition-colors duration-state-change ease-state-change";
  });

  nodes.forEach((node) => {
    node.classList.remove("border-light-primary");
    node.classList.add("border-light-outline-variant", "opacity-60");
    const icon = node.querySelector<HTMLElement>(".material-symbols-outlined")!;
    icon.textContent = "progress_activity";
    icon.classList.add("gk-spin");
    node.querySelector<HTMLElement>(".tabular-nums")!.textContent = "...";
  });

  nodes.forEach((node, idx) => {
    const t = setTimeout(() => {
      node.classList.remove("border-light-outline-variant", "opacity-60");
      node.classList.add("border-light-primary");
      const icon = node.querySelector<HTMLElement>(".material-symbols-outlined")!;
      icon.classList.remove("gk-spin");
      icon.textContent = "check_circle";
      node.querySelector<HTMLElement>(".tabular-nums")!.textContent = data.times[idx];
      if (idx === nodes.length - 1) renderScorecard(data);
    }, (idx + 1) * 220);
    activeTimers.push(t);
  });
}

presetButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    const preset = btn.getAttribute("data-preset");
    if (preset) runPipeline(preset);
  });
});

form.addEventListener("submit", (e: Event) => {
  e.preventDefault();
  const val = urlInput.value.trim();
  if (val.includes("108")) runPipeline("108");
  else if (val.includes("112")) runPipeline("112");
  else runPipeline("104");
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
// Robot Mascot Logic: Mouse-tracking eyes & Scroll tracking
(() => {
  const robotContainer = document.getElementById("scroll-robot-container");
  const robotEl = document.getElementById("scroll-robot");
  const robotEyes = document.getElementById("robot-eyes-tracking");
  const robotBubble = document.getElementById("robot-bubble");

  if (!robotContainer || !robotEl || !robotEyes) return;
  const robotToggleBtn = document.getElementById("robot-toggle-btn");
  const robotToggleIcon = document.getElementById("robot-toggle-icon");

  function applyRobotVisibility(isHidden: boolean): void {
    robotContainer!.hidden = isHidden;
    if (robotToggleIcon) {
      robotToggleIcon.textContent = isHidden ? "smart_toy" : "smart_toy";
      robotToggleIcon.style.opacity = isHidden ? "0.4" : "1";
    }
    if (robotToggleBtn) {
      robotToggleBtn.title = isHidden ? "Show robot" : "Hide robot";
      robotToggleBtn.setAttribute("aria-pressed", isHidden ? "false" : "true");
    }
    localStorage.setItem("gk-robot-hidden", isHidden ? "true" : "false");
  }

  // Load saved preference on page open
  const savedRobotHidden = localStorage.getItem("gk-robot-hidden") === "true";
  applyRobotVisibility(savedRobotHidden);

  if (robotToggleBtn) {
    robotToggleBtn.addEventListener("click", () => {
      applyRobotVisibility(!robotContainer!.hidden);
    });
  }

  // 1. Scroll Position Tracking (moves left to right)
  let lastScrollY = window.scrollY;
  let targetXPercent = 0;
  let currentXPercent = 0;
  let isMoving = false;
  let movingTimeout: ReturnType<typeof setTimeout> | null = null;
  let lastDirection: "right" | "left" = "right";

  const updateRobotPosition = () => {
    const maxScroll = document.documentElement.scrollHeight - window.innerHeight;
    if (maxScroll <= 0) return;

    const scrollFraction = window.scrollY / maxScroll;
    
    // Confine movement between 2rem (left) and calc(100% - 6rem) (right)
    const paddingLeft = 32; // 2rem
    const paddingRight = 96; // 6rem
    const availableWidth = window.innerWidth - paddingLeft - paddingRight;
    const targetLeft = paddingLeft + (scrollFraction * availableWidth);

    // Determine direction
    const currentScrollY = window.scrollY;
    const direction = currentScrollY > lastScrollY ? "right" : currentScrollY < lastScrollY ? "left" : lastDirection;
    lastScrollY = currentScrollY;
    lastDirection = direction;

    // Apply movement & flip direction facing
    robotContainer.style.left = `${targetLeft}px`;
    
    if (direction === "left") {
      robotEl.style.transform = "scaleX(-1)";
    } else {
      robotEl.style.transform = "scaleX(1)";
    }

    // Walking animation toggle
    if (!isMoving) {
      isMoving = true;
      robotEl.classList.add("robot-moving");
    }

    if (movingTimeout) clearTimeout(movingTimeout);
    movingTimeout = setTimeout(() => {
      isMoving = false;
      robotEl.classList.remove("robot-moving");
    }, 150);
  };

  window.addEventListener("scroll", updateRobotPosition, { passive: true });
  window.addEventListener("resize", updateRobotPosition, { passive: true });
  // Set initial position
  updateRobotPosition();

  // 2. Mouse Tracking Eyes
  document.addEventListener("mousemove", (e: MouseEvent) => {
    const rect = robotEyes.getBoundingClientRect();
    const eyeCenterX = rect.left + rect.width / 2;
    const eyeCenterY = rect.top + rect.height / 2;

    const dx = e.clientX - eyeCenterX;
    const dy = e.clientY - eyeCenterY;
    const distance = Math.hypot(dx, dy);

    // Limit eye movement inside the visor bounding box
    const maxEyeOffset = 4.5;
    const scale = distance > 0 ? Math.min(maxEyeOffset, distance * 0.03) / distance : 0;
    const moveX = dx * scale;
    const moveY = dy * scale;

    robotEyes.style.transform = `translate(${moveX}px, ${moveY}px)`;
  });

  // 3. Fun Interaction Messages
  const phrases = [
    "Analyzing diffs... 🔍",
    "Adversarial test generated! ⚡",
    "Eyes on the code! 👀",
    "Looking for ZeroDivision errors! 🤖",
    "Sandbox isolated! 🔒",
    "Keep scrolling! 🚀",
  ];

  robotEl.addEventListener("click", () => {
    if (!robotBubble) return;
    const randomPhrase = phrases[Math.floor(Math.random() * phrases.length)];
    robotBubble.textContent = randomPhrase;
    robotBubble.classList.remove("opacity-0", "translate-y-1");
    robotBubble.classList.add("opacity-100", "translate-y-0");

    setTimeout(() => {
      robotBubble.classList.add("opacity-0", "translate-y-1");
      robotBubble.classList.remove("opacity-100", "translate-y-0");
    }, 2500);
  });
})();
// Audit History (Supabase via GET /api/runs & GET /api/receipts/{id}/verify)
const API_BASE = ""; // e.g. "https://your-backend.onrender.com" if hosted separately

interface AuditRunSummary {
  receipt_id: string;
  repository: string;
  pull_request_ref: string;
  head_commit_sha: string;
  adapter_used: string;
  decision: "BLOCKED" | "NEEDS_HUMAN_QA" | "READY_FOR_QA";
  created_at: string;
}

async function loadAuditHistory(): Promise<void> {
  const listEl = document.getElementById("audit-history-list");
  if (!listEl) return;

  try {
    const res = await fetch(`${API_BASE}/api/runs?limit=20`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data: { runs: AuditRunSummary[] } = await res.json();

    if (!data.runs || data.runs.length === 0) {
      listEl.innerHTML = `<p class="font-mono text-mono-sm text-light-on-surface-variant">No audits stored yet.</p>`;
      return;
    }

    listEl.innerHTML = data.runs
      .map(
        (run) => `
        <div class="p-3 rounded border border-light-outline-variant bg-light-surface-container-low flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div class="font-mono text-mono-sm text-light-on-surface">${run.repository} · PR #${run.pull_request_ref}</div>
            <div class="font-mono text-mono-sm text-light-on-surface-variant">${run.head_commit_sha.slice(0, 7)} · ${run.adapter_used}</div>
          </div>
          <div class="flex items-center gap-2">
            <span class="font-label text-label-sm px-2 py-0.5 rounded border border-light-outline-variant">${run.decision}</span>
            <button
              type="button"
              data-verify-id="${run.receipt_id}"
              class="px-2 py-1 rounded border border-light-outline font-mono text-mono-sm hover:border-light-primary transition-colors"
            >
              Verify Signature
            </button>
          </div>
        </div>`
      )
      .join("");

    listEl.querySelectorAll<HTMLButtonElement>("[data-verify-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-verify-id");
        if (!id) return;
        btn.textContent = "Verifying...";
        try {
          const verifyRes = await fetch(`${API_BASE}/api/receipts/${id}/verify`);
          const result: { receipt_id: string; valid: boolean } = await verifyRes.json();
          btn.textContent = result.valid ? "Valid ✓" : "Invalid ✗";
        } catch {
          btn.textContent = "Error";
        }
      });
    });
  } catch (err) {
    console.warn("Failed to load audit history:", err);
    listEl.innerHTML = `<p class="font-mono text-mono-sm text-light-on-surface-variant">Could not reach /api/runs.</p>`;
  }
}

const refreshHistoryBtn = document.getElementById("refresh-history-btn");
if (refreshHistoryBtn) {
  refreshHistoryBtn.addEventListener("click", () => {
    void loadAuditHistory();
  });
}

void loadAuditHistory();