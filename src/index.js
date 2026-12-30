const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...SECURITY_HEADERS
    }
  });
}

function parseIndexes(raw) {
  if (!raw || typeof raw !== "string") return [];
  return raw
    .split(/\n|;/)
    .map(l => l.trim())
    .filter(Boolean)
    .map((line, i) => {
      const m = line.match(/(?:CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w`"-]+)\s+ON\s+)?([\w`"-]+)\s*\(([^)]+)\)/i);
      if (!m) return null;
      const name = (m[1] || ("idx_" + (i + 1))).replace(/[`"]/g, "");
      const table = m[2].replace(/[`"]/g, "").toLowerCase();
      const cols = m[3].split(",").map(c => c.trim().replace(/[`"]/g, "").split(/\s+/)[0].toLowerCase()).filter(Boolean);
      return { name, table, cols };
    })
    .filter(Boolean);
}

function stripCol(expr) {
  const cleaned = expr.trim().replace(/[`"]/g, "");
  const parts = cleaned.split(".");
  return parts[parts.length - 1].toLowerCase();
}

function analyzeSql(sqlInput, indexesInput, rowEstimateInput) {
  const sql = String(sqlInput || "").trim();
  if (!sql) {
    return { error: "SQL query is required." };
  }
  const normalized = sql.replace(/--[^\n]*/g, " ").replace(/\/\*[\s\S]*?\*\//g, " ").replace(/\s+/g, " ").trim();
  const rows = Math.max(100, Math.min(1000000000, Number(rowEstimateInput) || 250000));
  const indexes = parseIndexes(indexesInput);

  const fromMatch = normalized.match(/\bFROM\s+([\w`"-]+)(?:\s+(?:AS\s+)?([\w`"-]+))?/i);
  const table = fromMatch ? fromMatch[1].replace(/[`"]/g, "").toLowerCase() : "unknown_table";
  const selectMatch = normalized.match(/\bSELECT\s+([\s\S]*?)\s+FROM\b/i);
  const selectClause = selectMatch ? selectMatch[1].trim() : "*";
  const whereMatch = normalized.match(/\bWHERE\s+([\s\S]*?)(?=\bGROUP\s+BY\b|\bORDER\s+BY\b|\bLIMIT\b|\bHAVING\b|;|$)/i);
  const whereClause = whereMatch ? whereMatch[1].trim() : "";
  const groupMatch = normalized.match(/\bGROUP\s+BY\s+([\s\S]*?)(?=\bHAVING\b|\bORDER\s+BY\b|\bLIMIT\b|;|$)/i);
  const orderMatch = normalized.match(/\bORDER\s+BY\s+([\s\S]*?)(?=\bLIMIT\b|;|$)/i);
  const limitMatch = normalized.match(/\bLIMIT\s+(\d+)(?:\s+OFFSET\s+(\d+)|\s*,\s*(\d+))?/i);
  const joinMatches = [...normalized.matchAll(/\b(?:INNER|LEFT|RIGHT|FULL|CROSS)?\s*JOIN\s+([\w`"-]+)(?:\s+(?:AS\s+)?([\w`"-]+))?\s+ON\s+([\s\S]*?)(?=\b(?:INNER|LEFT|RIGHT|FULL|CROSS)?\s*JOIN\b|\bWHERE\b|\bGROUP\s+BY\b|\bORDER\s+BY\b|\bLIMIT\b|;|$)/gi)];

  const findings = [];
  const eqCols = [];
  const rangeCols = [];
  const sortCols = [];
  const groupCols = [];

  if (/^\*$|(?:^|,)\s*[\w`"-]+\.\*/.test(selectClause)) {
    findings.push({
      severity: "warn",
      code: "SELECT_STAR",
      title: "Avoid SELECT * in production queries",
      detail: "Fetching all columns prevents covering index-only scans and increases network & buffer pool I/O."
    });
  }

  if (whereClause) {
    if (/\bOR\b/i.test(whereClause)) {
      findings.push({
        severity: "warn",
        code: "OR_PREDICATE",
        title: "OR predicate may disable single B-tree index scan",
        detail: "Consider rewriting OR across different columns as UNION ALL or using IN (...) when targeting the same column."
      });
    }
    const parts = whereClause.split(/\bAND\b/i).map(p => p.trim()).filter(Boolean);
    for (const p of parts) {
      const fnWrap = p.match(/([a-z_][a-z0-9_]*)\s*\(\s*([\w`"-]+(?:\.[\w`"-]+)?)\s*\)\s*(=|!=|<>|<|>|<=|>=|LIKE|IN)/i);
      if (fnWrap) {
        const fnName = fnWrap[1].toUpperCase();
        const col = stripCol(fnWrap[2]);
        findings.push({
          severity: "high",
          code: "NON_SARGABLE_FN",
          title: `Non-SARGable function ${fnName}(${col}) in WHERE`,
          detail: `Wrapping column '${col}' in ${fnName}() prevents standard B-tree seeks. Use a functional/expression index or rewrite as a range predicate.`
        });
        continue;
      }
      const leadWild = p.match(/([\w`"-]+(?:\.[\w`"-]+)?)\s+(?:I?LIKE)\s+['"]%/i);
      if (leadWild) {
        const col = stripCol(leadWild[1]);
        findings.push({
          severity: "high",
          code: "LEADING_WILDCARD",
          title: `Leading wildcard LIKE '%...' on '${col}'`,
          detail: "B-tree indexes cannot accelerate leading-wildcard patterns. Consider a trigram (pg_trgm) or full-text inverted index."
        });
        continue;
      }
      const neq = p.match(/([\w`"-]+(?:\.[\w`"-]+)?)\s*(!=|<>|NOT\s+IN)/i);
      if (neq) {
        const col = stripCol(neq[1]);
        findings.push({
          severity: "warn",
          code: "NEGATION_PREDICATE",
          title: `Negation predicate on '${col}'`,
          detail: "Negations (!=, <>, NOT IN) typically have low selectivity and often degrade to full scans."
        });
        continue;
      }
      const eq = p.match(/^\(?\s*([\w`"-]+(?:\.[\w`"-]+)?)\s*(=|\bIN\b|\bIS\s+NULL\b)/i);
      if (eq) {
        const col = stripCol(eq[1]);
        if (!eqCols.includes(col)) eqCols.push(col);
        continue;
      }
      const rng = p.match(/^\(?\s*([\w`"-]+(?:\.[\w`"-]+)?)\s*(>=|<=|>|<|\bBETWEEN\b|\bLIKE\b)/i);
      if (rng) {
        const col = stripCol(rng[1]);
        if (!rangeCols.includes(col) && !eqCols.includes(col)) rangeCols.push(col);
      }
    }
  } else {
    findings.push({
      severity: "high",
      code: "MISSING_WHERE",
      title: "No WHERE clause detected",
      detail: "Unfiltered queries scan the entire table unless satisfied by a small LIMIT or covering index."
    });
  }

  if (groupMatch) {
    for (const rawCol of groupMatch[1].split(",")) {
      const col = stripCol(rawCol.split(/\s+/)[0]);
      if (col && !groupCols.includes(col)) groupCols.push(col);
    }
  }
  if (orderMatch) {
    for (const rawCol of orderMatch[1].split(",")) {
      const col = stripCol(rawCol.trim().split(/\s+/)[0]);
      if (col && !sortCols.includes(col)) sortCols.push(col);
    }
  }

  if (limitMatch) {
    const offsetVal = Number(limitMatch[2] || (limitMatch[3] ? limitMatch[1] : 0));
    if (offsetVal >= 1000) {
      findings.push({
        severity: "warn",
        code: "DEEP_OFFSET",
        title: `Deep OFFSET pagination (${offsetVal.toLocaleString()} rows)`,
        detail: "Large OFFSET forces the engine to scan and discard thousands of rows. Switch to keyset (cursor) pagination."
      });
    }
  }

  // ESR order: Equality -> Sort/Group -> Range (if no range before sort) or Equality -> Range
  const esrCols = [];
  for (const c of eqCols) if (!esrCols.includes(c)) esrCols.push(c);
  if (rangeCols.length === 0) {
    for (const c of (sortCols.length ? sortCols : groupCols)) if (!esrCols.includes(c)) esrCols.push(c);
  } else {
    for (const c of rangeCols) if (!esrCols.includes(c)) esrCols.push(c);
    for (const c of sortCols) if (!esrCols.includes(c)) esrCols.push(c);
  }

  const tableIndexes = indexes.filter(ix => ix.table === table);
  let bestIndex = null;
  let bestMatchLen = 0;
  for (const ix of tableIndexes) {
    let m = 0;
    for (let i = 0; i < ix.cols.length && i < esrCols.length; i++) {
      if (ix.cols[i] === esrCols[i]) m++;
      else break;
    }
    if (m > bestMatchLen) {
      bestMatchLen = m;
      bestIndex = ix;
    }
  }

  const plan = [];
  let estRows = rows;
  let cost = 0;

  if (bestIndex && bestMatchLen > 0) {
    const selectivity = Math.pow(0.05, Math.min(bestMatchLen, eqCols.length)) * (bestMatchLen > eqCols.length ? 0.15 : 1);
    estRows = Math.max(1, Math.round(rows * selectivity));
    const accessType = bestMatchLen >= eqCols.length && eqCols.length > 0 && rangeCols.length === 0 ? "Index Seek" : "Index Range Scan";
    const stepCost = Math.max(1, Math.round(Math.log2(rows) + estRows * 0.08));
    cost += stepCost;
    plan.push({
      op: accessType,
      target: `${table} USING ${bestIndex.name} (${bestIndex.cols.slice(0, bestMatchLen).join(", ")})`,
      estRows,
      cost: stepCost,
      status: "good"
    });
  } else {
    const stepCost = Math.round(rows * 0.25);
    cost += stepCost;
    plan.push({
      op: "Full Table Scan",
      target: table,
      estRows: rows,
      cost: stepCost,
      status: "bad"
    });
    if (esrCols.length > 0) {
      findings.push({
        severity: "high",
        code: "FULL_TABLE_SCAN",
        title: `No matching leading-prefix index on '${table}'`,
        detail: `Query filters/sorts on (${esrCols.join(", ")}) but no existing index starts with '${esrCols[0]}'.`
      });
    }
  }

  for (const jm of joinMatches) {
    const jTable = jm[1].replace(/[`"]/g, "").toLowerCase();
    const jCost = Math.round(estRows * 0.12 + 25);
    cost += jCost;
    plan.push({
      op: "Hash Join",
      target: `${jTable} ON ${jm[3].trim()}`,
      estRows: Math.max(1, Math.round(estRows * 1.1)),
      cost: jCost,
      status: "warn"
    });
  }

  if (groupCols.length > 0) {
    const gCost = Math.round(estRows * 0.15);
    cost += gCost;
    plan.push({
      op: "Hash Aggregate",
      target: `GROUP BY ${groupCols.join(", ")}`,
      estRows: Math.max(1, Math.round(estRows * 0.2)),
      cost: gCost,
      status: "warn"
    });
  }

  if (sortCols.length > 0) {
    const indexCoversSort = bestIndex && sortCols.every((c, idx) => bestIndex.cols[eqCols.length + idx] === c) && rangeCols.length === 0;
    if (indexCoversSort) {
      plan.push({
        op: "Index-Ordered Output",
        target: `ORDER BY ${sortCols.join(", ")} (filesort avoided)`,
        estRows,
        cost: 1,
        status: "good"
      });
    } else {
      const sCost = Math.round(estRows * Math.log2(Math.max(2, estRows)) * 0.04);
      cost += sCost;
      plan.push({
        op: "External Filesort",
        target: `ORDER BY ${sortCols.join(", ")}`,
        estRows,
        cost: sCost,
        status: "warn"
      });
    }
  }

  if (limitMatch) {
    const lim = Number(limitMatch[3] || limitMatch[1] || 10);
    plan.push({
      op: "Limit",
      target: `Return top ${lim} rows`,
      estRows: Math.min(estRows, lim),
      cost: 1,
      status: "good"
    });
  }

  const recommendations = [];
  if (esrCols.length > 0 && (!bestIndex || bestMatchLen < esrCols.length)) {
    const idxName = `idx_${table}_${esrCols.slice(0, 4).join("_")}`;
    recommendations.push({
      rule: "ESR Composite B-Tree",
      ddl: `CREATE INDEX ${idxName} ON ${table} (${esrCols.join(", ")});`,
      reason: `Orders equality (${eqCols.join(", ") || "none"}) before range/sort (${[...rangeCols, ...sortCols].join(", ") || "none"}) to minimize scanned pages.`
    });
  }

  let score = 100;
  for (const f of findings) {
    score -= f.severity === "high" ? 25 : 10;
  }
  if (!bestIndex && esrCols.length === 0) score -= 10;
  score = Math.max(5, Math.min(100, score));

  return {
    table,
    score,
    totalCost: cost,
    estimatedRowsScanned: plan[0] ? plan[0].estRows : rows,
    esrOrder: { equality: eqCols, range: rangeCols, sort: sortCols, group: groupCols },
    matchedIndex: bestIndex ? bestIndex.name : null,
    plan,
    recommendations,
    findings
  };
}

const HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SQL Plan Lens — Index & SARGability Playground</title>
<style>
  :root {
    --bg: #0b1020; --surface: #121a2e; --surface2: #19243e; --border: #273456;
    --text: #e6edf7; --muted: #93a4c3; --accent: #38bdf8; --accent2: #818cf8;
    --good: #22c55e; --warn: #f59e0b; --bad: #ef4444;
  }
  [data-theme="light"] {
    --bg: #f4f7fb; --surface: #ffffff; --surface2: #eef2f8; --border: #d5dfec;
    --text: #0f172a; --muted: #475569; --accent: #0284c7; --accent2: #4f46e5;
    --good: #16a34a; --warn: #d97706; --bad: #dc2626;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 16px; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; padding-bottom: 12px; border-bottom: 1px solid var(--border); }
  h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.02em; display: flex; align-items: center; gap: 8px; }
  .badge { font-size: 0.72rem; padding: 2px 8px; border-radius: 999px; background: var(--surface2); border: 1px solid var(--border); color: var(--accent); font-weight: 600; }
  .sub { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
  .btn { cursor: pointer; border: 1px solid var(--border); background: var(--surface2); color: var(--text); padding: 8px 12px; border-radius: 8px; font-size: 0.85rem; font-weight: 600; transition: 0.15s; }
  .btn:hover { border-color: var(--accent); }
  .btn-primary { background: linear-gradient(135deg, var(--accent), var(--accent2)); color: #fff; border: none; }
  .presets { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
  .grid { display: grid; grid-template-columns: 1fr; gap: 16px; }
  @media (min-width: 860px) { .grid { grid-template-columns: 1.05fr 0.95fr; } }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px; min-width: 0; }
  label { display: block; font-size: 0.8rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin-bottom: 6px; }
  textarea, input[type="number"] { width: 100%; background: var(--surface2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem; resize: vertical; }
  textarea:focus, input:focus { outline: 2px solid var(--accent); border-color: transparent; }
  .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin-top: 10px; }
  .row > div { flex: 1 1 160px; }
  .kpis { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 14px; }
  .kpi { background: var(--surface2); border: 1px solid var(--border); border-radius: 10px; padding: 10px; text-align: center; min-width: 0; }
  .kpi-val { font-size: 1.25rem; font-weight: 800; word-break: break-word; }
  .kpi-lbl { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; }
  .step { border-left: 3px solid var(--accent); background: var(--surface2); padding: 9px 11px; border-radius: 0 8px 8px 0; margin-bottom: 8px; font-size: 0.86rem; }
  .step.good { border-left-color: var(--good); }
  .step.warn { border-left-color: var(--warn); }
  .step.bad { border-left-color: var(--bad); }
  .step-top { display: flex; justify-content: space-between; gap: 8px; font-weight: 700; flex-wrap: wrap; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; word-break: break-word; }
  .ddl-box { background: var(--surface2); border: 1px solid var(--border); border-radius: 8px; padding: 10px; margin-bottom: 10px; }
  .finding { padding: 9px 11px; border-radius: 8px; border: 1px solid var(--border); margin-bottom: 8px; background: var(--surface2); }
  .sev-high { color: var(--bad); font-weight: 800; }
  .sev-warn { color: var(--warn); font-weight: 800; }
  .muted { color: var(--muted); font-size: 0.82rem; }
  h2 { font-size: 0.95rem; margin: 14px 0 8px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>SQL Plan Lens <span class="badge">ESR Index Advisor</span></h1>
      <p class="sub">Audit SQL SARGability, simulate B-tree execution plans, and generate composite CREATE INDEX DDL.</p>
    </div>
    <button class="btn" id="themeBtn" type="button">Toggle Theme</button>
  </header>

  <div class="presets">
    <button class="btn" type="button" data-preset="orders">E-Commerce Orders</button>
    <button class="btn" type="button" data-preset="logs">Non-SARGable Logs</button>
    <button class="btn" type="button" data-preset="covered">Indexed Seek</button>
  </div>

  <div class="grid">
    <section class="card">
      <label for="sqlInput">SQL Query</label>
      <textarea id="sqlInput" rows="8" spellcheck="false"></textarea>
      <div style="margin-top:12px;">
        <label for="idxInput">Existing Indexes (one per line)</label>
        <textarea id="idxInput" rows="4" spellcheck="false" placeholder="CREATE INDEX idx_orders_tenant ON orders (tenant_id, status);"></textarea>
      </div>
      <div class="row">
        <div>
          <label for="rowsInput">Estimated Table Rows</label>
          <input id="rowsInput" type="number" value="500000" min="100" step="10000">
        </div>
        <button class="btn btn-primary" id="runBtn" type="button">Analyze Query Plan</button>
      </div>
    </section>

    <section class="card" id="outCard">
      <div class="kpis">
        <div class="kpi"><div class="kpi-val" id="kScore">--</div><div class="kpi-lbl">Health Score</div></div>
        <div class="kpi"><div class="kpi-val" id="kRows">--</div><div class="kpi-lbl">Est. Rows Scanned</div></div>
        <div class="kpi"><div class="kpi-val" id="kCost">--</div><div class="kpi-lbl">Relative Cost</div></div>
      </div>
      <h2>Simulated Execution Plan</h2>
      <div id="planOut" class="muted">Run an analysis to inspect plan operators.</div>
      <h2>Recommended Composite Indexes</h2>
      <div id="recOut" class="muted">--</div>
      <h2>SARGability &amp; Query Findings</h2>
      <div id="findOut" class="muted">--</div>
    </section>
  </div>
</div>
<script>
const PRESETS = {
  orders: {
    sql: "SELECT id, total_cents, created_at\nFROM orders\nWHERE tenant_id = 42\n  AND status = 'paid'\n  AND created_at >= '2026-01-01'\nORDER BY created_at DESC\nLIMIT 50 OFFSET 2000;",
    idx: "CREATE INDEX idx_orders_created ON orders (created_at);",
    rows: 1200000
  },
  logs: {
    sql: "SELECT *\nFROM telemetry_logs\nWHERE LOWER(service_name) = 'auth-api'\n  AND message LIKE '%timeout%'\n  OR status_code != 200\nORDER BY ts DESC\nLIMIT 100;",
    idx: "CREATE INDEX idx_logs_svc ON telemetry_logs (service_name, ts);",
    rows: 8500000
  },
  covered: {
    sql: "SELECT id, email, plan_tier\nFROM accounts\nWHERE org_id = 99\n  AND status = 'active'\nORDER BY created_at DESC\nLIMIT 25;",
    idx: "CREATE INDEX idx_accounts_esr ON accounts (org_id, status, created_at);",
    rows: 400000
  }
};

const sqlEl = document.getElementById("sqlInput");
const idxEl = document.getElementById("idxInput");
const rowsEl = document.getElementById("rowsInput");

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;" }[c]));
}

async function runAnalysis() {
  const btn = document.getElementById("runBtn");
  btn.disabled = true;
  btn.textContent = "Analyzing...";
  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sql: sqlEl.value, indexes: idxEl.value, rows: Number(rowsEl.value) })
    });
    const data = await res.json();
    if (data.error) {
      document.getElementById("planOut").innerHTML = '<div class="finding"><span class="sev-high">Error:</span> ' + esc(data.error) + '</div>';
      return;
    }
    const scoreEl = document.getElementById("kScore");
    scoreEl.textContent = data.score + "/100";
    scoreEl.style.color = data.score >= 80 ? "var(--good)" : data.score >= 50 ? "var(--warn)" : "var(--bad)";
    document.getElementById("kRows").textContent = Number(data.estimatedRowsScanned).toLocaleString();
    document.getElementById("kCost").textContent = Number(data.totalCost).toLocaleString();

    document.getElementById("planOut").innerHTML = data.plan.map(s =>
      '<div class="step ' + esc(s.status) + '">' +
      '<div class="step-top"><span>' + esc(s.op) + '</span><span>cost ' + Number(s.cost).toLocaleString() + ' &middot; ~' + Number(s.estRows).toLocaleString() + ' rows</span></div>' +
      '<div class="mono muted">' + esc(s.target) + '</div></div>'
    ).join("");

    if (data.recommendations.length) {
      document.getElementById("recOut").innerHTML = data.recommendations.map(r =>
        '<div class="ddl-box"><div style="font-weight:700;margin-bottom:4px;">' + esc(r.rule) + '</div>' +
        '<div class="mono" style="color:var(--accent);margin-bottom:6px;">' + esc(r.ddl) + '</div>' +
        '<div class="muted">' + esc(r.reason) + '</div></div>'
      ).join("");
    } else {
      document.getElementById("recOut").innerHTML = '<div class="finding" style="color:var(--good);">Existing index already covers the optimal ESR prefix.</div>';
    }

    if (data.findings.length) {
      document.getElementById("findOut").innerHTML = data.findings.map(f =>
        '<div class="finding"><div><span class="sev-' + esc(f.severity) + '">[' + esc(f.severity.toUpperCase()) + ']</span> <strong>' + esc(f.title) + '</strong></div>' +
        '<div class="muted" style="margin-top:3px;">' + esc(f.detail) + '</div></div>'
      ).join("");
    } else {
      document.getElementById("findOut").innerHTML = '<div class="finding" style="color:var(--good);">No SARGability or pagination anti-patterns detected.</div>';
    }
  } finally {
    btn.disabled = false;
    btn.textContent = "Analyze Query Plan";
  }
}

document.querySelectorAll("[data-preset]").forEach(b => {
  b.addEventListener("click", () => {
    const p = PRESETS[b.dataset.preset];
    sqlEl.value = p.sql;
    idxEl.value = p.idx;
    rowsEl.value = p.rows;
    runAnalysis();
  });
});

document.getElementById("runBtn").addEventListener("click", runAnalysis);
document.getElementById("themeBtn").addEventListener("click", () => {
  const cur = document.documentElement.getAttribute("data-theme");
  document.documentElement.setAttribute("data-theme", cur === "light" ? "dark" : "light");
});

// Load initial preset
sqlEl.value = PRESETS.orders.sql;
idxEl.value = PRESETS.orders.idx;
rowsEl.value = PRESETS.orders.rows;
runAnalysis();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ ok: true });
    }
    if (request.method === "POST" && url.pathname === "/api/analyze") {
      try {
        const body = await request.json();
        const result = analyzeSql(body.sql, body.indexes, body.rows);
        return jsonResponse(result, result.error ? 400 : 200);
      } catch (e) {
        return jsonResponse({ error: "Invalid JSON payload." }, 400);
      }
    }
    if (request.method === "GET" && url.pathname === "/") {
      return new Response(HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          ...SECURITY_HEADERS
        }
      });
    }
    return jsonResponse({ error: "Not Found" }, 404);
  }
};