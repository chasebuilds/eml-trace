"""Self-contained frosted-glass HTML report.

No external requests: no web fonts, no CDN scripts, and a Content-Security-Policy
that blocks network loads, because the page displays attacker-controlled text.
"""

from __future__ import annotations

import json

from .analyze import Report

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<title>eml-trace report</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --paper: #f7efe2; --stamp: #e2583a;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .40);
  --glass: rgba(255, 250, 244, .22); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .55); --card-hi: rgba(255, 255, 255, .80); --solidcard: rgba(255, 252, 248, .88);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f8a66; --good-bg: rgba(31, 154, 114, .15); --bad: #c0402a; --bad-bg: rgba(226, 88, 58, .15); --warn: #9a5e0c; --warn-bg: rgba(200, 130, 20, .16);
  --solid: #2a2019; --solid-fg: #fbf5ee;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: "Cascadia Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --paper: #4a3a2e; --stamp: #ff7a55;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .40);
  --glass: rgba(34, 24, 18, .34); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .58); --card-hi: rgba(70, 54, 42, .78); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --paper: #4a3a2e; --stamp: #ff7a55;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .40);
  --glass: rgba(34, 24, 18, .34); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .58); --card-hi: rgba(70, 54, 42, .78); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }
* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num, code { font-family: var(--f-num); font-variant-numeric: tabular-nums }
.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
.room .letter { right: 10%; top: 13%; width: 22%; height: 28%; border-radius: 6px; background:
  linear-gradient(155deg, transparent 49.5%, rgba(0,0,0,.14) 50%, transparent 51%) top/100% 60% no-repeat,
  linear-gradient(205deg, transparent 49.5%, rgba(0,0,0,.14) 50%, transparent 51%) top/100% 60% no-repeat,
  radial-gradient(circle at 84% 22%, var(--stamp) 0 7%, transparent 7.5%), var(--paper); transform: rotate(-4deg); box-shadow: 0 10px 30px -12px var(--shadow) }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }
.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge); transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }
.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; padding: 18px 16px 110px }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 520px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, #fff, var(--me) 55%, #3f6532) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2) }
.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(22px, 3.2vw, 30px); font-weight: 600; letter-spacing: -.02em; overflow-wrap: anywhere }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch; overflow-wrap: anywhere }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { display: flex; flex-direction: column; gap: 14px }
.view.anim { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }
.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2) }
.tile .big { font-size: 28px; font-weight: 600; overflow-wrap: anywhere }
.tile .big small { font-size: 15px; opacity: .55 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .78 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 9px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.good { background: var(--good-bg); color: var(--good) } .pill.bad { background: var(--bad-bg); color: var(--bad) }
.pill.warn { background: var(--warn-bg); color: var(--warn) } .pill.flat { background: var(--card); color: var(--ink-2) }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600 }
.panel-card p { margin: 0 0 10px }
.reasons { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px }
.reasons li { display: grid; grid-template-columns: 52px minmax(0, 1fr); gap: 10px; align-items: start; padding: 10px 12px; border-radius: 12px; background: var(--card) }
.reasons .w { font-family: var(--f-num); font-weight: 600; text-align: right }
.reasons .w.pos { color: var(--bad) } .reasons .w.neg { color: var(--good) }
.reasons b { font-weight: 600 } .reasons .d { color: var(--ink-2); font-size: 13px; overflow-wrap: anywhere }
.sev { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; vertical-align: 1px }
.sev.high { background: var(--bad) } .sev.medium { background: var(--warn) } .sev.low { background: var(--ink-3) } .sev.info { background: var(--good) }
.meter { height: 10px; border-radius: 99px; background: var(--card-hi); overflow: hidden; margin-top: 6px }
.meter i { display: block; height: 100%; border-radius: 99px }
.align { display: grid; grid-template-columns: minmax(0, 1fr) 120px minmax(0, 1fr) 120px minmax(0, 1fr); align-items: center; gap: 6px }
.node { padding: 12px 14px; border-radius: 14px; background: var(--card-hi); border: 1px solid var(--glass-edge); min-width: 0 }
.node .k { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--ink-2) }
.node .v { font-family: var(--f-num); font-size: 13px; font-weight: 600; overflow-wrap: anywhere }
.node.center { background: var(--solid); color: var(--solid-fg) } .node.center .k { color: inherit; opacity: .75 }
.link { display: flex; flex-direction: column; align-items: center; gap: 4px; font-size: 11px; color: var(--ink-2); text-align: center }
.link .ln { width: 100%; height: 3px; border-radius: 3px }
.ln.ok { background: var(--good) } .ln.no { background: repeating-linear-gradient(90deg, var(--bad) 0 6px, transparent 6px 10px) }
.stack { display: flex; flex-direction: column; gap: 8px }
table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 8px; white-space: nowrap }
td { padding: 8px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top; overflow-wrap: anywhere }
.scroll { overflow-x: auto } .scroll table { min-width: 520px }
.raw { margin: 0; font: 12px/1.55 var(--f-num); white-space: pre-wrap; overflow-wrap: anywhere }
.raw .h { display: block; padding: 2px 8px; border-left: 3px solid transparent; border-radius: 4px }
.raw .h.key { background: var(--card) } .raw .h.flag { border-left-color: var(--bad); background: var(--bad-bg) }
.raw .n { color: var(--me); font-weight: 600 } .raw .ln { color: var(--ink-3); user-select: none; display: inline-block; min-width: 3.2em }
svg text { font-family: var(--f-ui); fill: var(--ink) }
svg .muted { fill: var(--ink-2) }
.hint { font-size: 11.5px; color: var(--ink-3); margin-top: 10px }
.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: 16px; display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }
@media (prefers-reduced-motion: reduce) { .view { animation: none } .card { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none }
  .align { grid-template-columns: minmax(0, 1fr) } .link { flex-direction: row } .link .ln { width: 40px } }
@media (max-width: 520px) { .who span { display: none } .tile .big { font-size: 22px } .dock button { padding: 9px 11px; font-size: 12.5px } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="letter"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who"><b>ET</b><span>eml-trace</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="mid"></span></div>
    <span class="chip">offline, no lookups</span>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Verdict</button>
  <button type="button" data-view="auth">Authentication</button>
  <button type="button" data-view="hops">Hops</button>
  <button type="button" data-view="indicators">Indicators</button>
  <button type="button" data-view="headers">Raw headers</button>
</nav>
<script id="data" type="application/json">__DATA__</script>
<script>
const R = JSON.parse(document.getElementById("data").textContent);
const stage = document.getElementById("stage");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const pill = (txt, cls) => `<span class="pill ${cls}">${esc(txt)}</span>`;
const resCls = r => r === "pass" ? "good" : (r === "fail" || r === "permerror" || r === "softfail") ? "bad" : "flat";
const vColor = k => k === "likely-spoofed" ? "var(--bad)" : k === "suspicious" ? "var(--warn)" : "var(--good)";
document.getElementById("mid").textContent = (R.summary.subject || "(no subject)") + "  |  " + (R.summary.from || "(no From)");
function fmtDelay(s) {
  if (s == null) return "-";
  const a = Math.abs(s), sign = s < 0 ? "-" : "+";
  if (a < 120) return sign + Math.round(a) + "s";
  if (a < 7200) return sign + (a / 60).toFixed(1) + "m";
  return sign + (a / 3600).toFixed(1) + "h";
}
function reasonsList(items) {
  if (!items.length) return `<p class="note">No indicators fired.</p>`;
  return `<ul class="reasons">${items.map(i => `<li><span class="w ${i.weight > 0 ? "pos" : "neg"}">${i.weight > 0 ? "+" : ""}${i.weight}</span>
    <div><b><span class="sev ${esc(i.severity)}"></span>${esc(i.title)}</b><div class="d">${esc(i.detail)}</div></div></li>`).join("")}</ul>`;
}
function overview() {
  const v = R.verdict, a = R.auth, hops = R.hops.hops;
  const pos = R.indicators.filter(i => i.weight > 0).length;
  return `<div class="head"><div><h1>${esc(v.label)}</h1><p class="sub">${esc(R.summary.subject || "(no subject)")}<br>From ${esc(R.summary.from || "-")}</p></div><span class="tag">${esc(R.source)}</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Heuristic score</span><span class="big num">${v.score}<small>/100</small></span>
      <div class="meter"><i style="width:${v.score}%;background:${vColor(v.key)}"></i></div></div>
    <div class="card lift tile"><span class="lbl">DMARC (computed, relaxed)</span><span class="big">${esc(a.dmarc.computed_relaxed)}</span>${pill("reported: " + a.dmarc.reported, resCls(a.dmarc.reported))}</div>
    <div class="card lift tile"><span class="lbl">Hops</span><span class="big num">${hops.length}</span><span class="note">transit ${fmtDelay(R.hops.total_transit_s)}</span></div>
    <div class="card lift tile"><span class="lbl">Reasons</span><span class="big num">${pos}</span><span class="note">${R.indicators.length - pos} mitigating</span></div>
  </div>
  <section class="card panel-card solid-read"><h2>Why</h2>${reasonsList(R.indicators)}
  <p class="hint">${esc(v.note)}</p></section>`;
}
function alignLink(ok, label) {
  return `<div class="link"><span>${esc(label)}</span><i class="ln ${ok ? "ok" : "no"}"></i>${pill(ok ? "aligned" : "not aligned", ok ? "good" : "bad")}</div>`;
}
function auth() {
  const a = R.auth, dRel = a.dkim.some(d => d.aligned_relaxed), dStr = a.dkim.some(d => d.aligned_strict);
  const dkimNodes = a.dkim.length ? a.dkim.map(d => `<div class="node"><div class="k">DKIM d=</div><div class="v">${esc(d.d)}</div>
      ${pill(d.aligned_strict ? "aligned (strict)" : d.aligned_relaxed ? "aligned (relaxed)" : "not aligned", d.aligned_relaxed ? "good" : "bad")} ${pill("reported " + d.reported, resCls(d.reported))} ${d.offline ? pill("body hash " + d.offline.body_hash, resCls(d.offline.body_hash)) + " " + pill("signature " + d.offline.signature, resCls(d.offline.signature)) : ""}</div>`).join("")
    : `<div class="node"><div class="k">DKIM</div><div class="v">no signature</div></div>`;
  const arc = a.arc;
  return `<div class="head"><div><h1>Authentication and alignment</h1><p class="sub">DMARC passes when SPF or DKIM passes for a domain that matches the visible From domain. Relaxed mode compares organizational domains; strict mode needs an exact match.</p></div>
    <span class="tag">DMARC ${esc(a.dmarc.computed_relaxed)} (relaxed)</span></div>
  <section class="card panel-card"><h2>Who vouches for the From domain</h2>
    <div class="align">
      <div class="node"><div class="k">SPF (envelope)</div><div class="v">${esc(a.spf.domain || "-")}</div>${pill("spf " + a.spf.result, resCls(a.spf.result))} <span class="note">via ${esc(a.spf.source)}</span></div>
      ${alignLink(a.spf.aligned_relaxed, a.spf.aligned_strict ? "strict + relaxed" : "relaxed")}
      <div class="node center"><div class="k">RFC5322.From</div><div class="v">${esc(a.from.domain || "-")}</div><div class="k">org: ${esc(a.from.org_domain || "-")}</div></div>
      ${alignLink(dRel, dStr ? "strict + relaxed" : "relaxed (any d=)")}
      <div class="stack">${dkimNodes}</div>
    </div>
    <p class="hint">Organizational domains use a small bundled subset of the Public Suffix List. SPF cannot be re-checked offline; its result is read from the headers.</p></section>
  <div class="grid2">
    <section class="card panel-card solid-read"><h2>Reported results</h2><div class="scroll"><table><thead><tr><th>authserv-id</th><th>method</th><th>result</th><th>details</th></tr></thead><tbody>
      ${a.authentication_results.flatMap(ar => ar.results.map(r => `<tr><td>${esc(ar.authserv_id)}</td><td>${esc(r.method)}</td><td>${pill(r.result, resCls(r.result))}</td><td class="num">${esc(Object.entries(r.props).map(([k, v]) => k + "=" + v).join(" "))}</td></tr>`)).join("") || `<tr><td colspan="4">No Authentication-Results header.</td></tr>`}
    </tbody></table></div></section>
    <section class="card panel-card solid-read"><h2>ARC chain ${pill(arc.status, arc.status === "pass" ? "good" : arc.status === "fail" ? "bad" : "flat")}</h2>
      ${arc.sets.length ? `<table><thead><tr><th>i</th><th>sealer</th><th>cv</th><th>AAR said</th></tr></thead><tbody>${arc.sets.map(s => `<tr><td class="num">${s.instance}</td><td>${esc(s.seal.d || "-")}</td><td>${esc(s.seal.cv || "-")}</td><td>${s.aar ? esc(s.aar.results.map(r => r.method + "=" + r.result).join(", ")) : "-"}</td></tr>`).join("")}</tbody></table>` : `<p class="note">No ARC headers.</p>`}
      ${arc.problems.map(p => `<p class="note">${esc(p)}</p>`).join("")}
      <p class="hint">${esc(arc.note)}</p></section>
  </div>
  ${R.hops && a.dkim.some(d => d.offline) ? `<section class="card panel-card solid-read"><h2>Offline DKIM</h2><div class="scroll"><table><thead><tr><th>d / s</th><th>body hash</th><th>signature</th><th>notes</th></tr></thead><tbody>
    ${a.dkim.filter(d => d.offline).map(d => `<tr><td>${esc(d.d)} / ${esc(d.offline.s)}</td><td>${pill(d.offline.body_hash, resCls(d.offline.body_hash))}<div class="note">${esc(d.offline.body_hash_detail)}</div></td><td>${pill(d.offline.signature, resCls(d.offline.signature))}<div class="note">${esc(d.offline.signature_detail)}</div></td><td class="note">${esc(d.offline.notes.join(" "))}</td></tr>`).join("")}
  </tbody></table></div></section>` : ""}`;
}
function timeline() {
  const hops = R.hops.hops;
  if (!hops.length) return `<p class="note">No Received headers.</p>`;
  const rowH = 78, top = 30, W = 760, H = top + rowH * hops.length;
  let s = `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Hop timeline">`;
  hops.forEach((h, k) => {
    const y = top + k * rowH;
    if (k > 0) {
      const d = h.delay_s, col = d == null ? "var(--ink-3)" : d < -2 ? "var(--bad)" : d > 3600 ? "var(--warn)" : "var(--good)";
      s += `<line x1="40" y1="${y - rowH + 12}" x2="40" y2="${y - 12}" stroke="${col}" stroke-width="4" stroke-linecap="round"${d == null ? ' stroke-dasharray="4 6"' : ""}/>`;
      s += `<rect x="58" y="${y - rowH / 2 - 11}" width="76" height="22" rx="11" fill="${col}" opacity=".18"/>`;
      s += `<text x="96" y="${y - rowH / 2 + 4}" text-anchor="middle" font-size="12" font-weight="600" style="fill:${col}">${esc(fmtDelay(d))}</text>`;
    }
    const flagged = h.flags.some(f => ["impossible_order", "clock_skew", "private_between_public", "reserved_ip", "helo_rdns_mismatch"].includes(f));
    s += `<circle cx="40" cy="${y}" r="11" fill="${flagged ? "var(--bad)" : "var(--solid)"}"/><text x="40" y="${y + 4}" text-anchor="middle" font-size="11" font-weight="700" style="fill:var(--solid-fg)">${h.index}</text>`;
    const src = (h.helo || h.rdns || "?") + (h.ip ? "  [" + h.ip + "]" : "");
    s += `<text x="160" y="${y - 4}" font-size="13" font-weight="600">${esc(src.slice(0, 70))}</text>`;
    s += `<text x="160" y="${y + 14}" font-size="12" class="muted">by ${esc((h.by || "?").slice(0, 46))}  ${esc(h.date ? h.date.replace("T", " ") : "no date")}${h.flags.length ? "  !" + esc(h.flags.join(", ")) : ""}</text>`;
  });
  return s + `</svg>`;
}
function hops() {
  const H = R.hops;
  return `<div class="head"><div><h1>Received chain</h1><p class="sub">Oldest hop at the top. Each server adds its own line, so only the hops added by servers you trust are reliable; anything below can be written by the sender.</p></div><span class="tag">transit ${esc(fmtDelay(H.total_transit_s))}</span></div>
  <section class="card panel-card">${timeline()}<p class="hint">Green: normal delay. Amber: over an hour. Red: time runs backwards (clock skew or forged hop).</p></section>
  ${H.findings.length ? `<section class="card panel-card solid-read"><h2>Chain findings</h2>${H.findings.map(f => `<p>${esc(f.detail)}</p>`).join("")}</section>` : ""}
  <section class="card panel-card solid-read"><h2>Hop details</h2><div class="scroll"><table><thead><tr><th>#</th><th>HELO</th><th>rDNS (as stated)</th><th>IP</th><th>by</th><th>with</th></tr></thead><tbody>
    ${H.hops.map(h => `<tr><td class="num">${h.index}</td><td>${esc(h.helo || "-")}</td><td>${esc(h.rdns || "-")}</td><td class="num">${esc(h.ip || "-")} <span class="note">${esc(h.ip_class)}</span></td><td>${esc(h.by || "-")}</td><td>${esc(h.with || "-")}</td></tr>`).join("")}
  </tbody></table></div></section>`;
}
function indicators() {
  const fired = new Set(R.indicators.map(i => i.id));
  const rows = Object.entries(R.weights).map(([id, w]) => `<tr${fired.has(id) ? ' style="font-weight:600"' : ""}><td>${fired.has(id) ? pill("fired", w.weight > 0 ? "bad" : "good") : ""}</td><td>${esc(w.title)}</td><td class="num">${w.weight > 0 ? "+" : ""}${w.weight}</td><td class="note">${esc(w.meaning)}</td></tr>`).join("");
  const links = R.content.links, atts = R.content.attachments;
  return `<div class="head"><div><h1>Indicators</h1><p class="sub">Every weight is listed. The score is their sum, clamped to 0-100: a heuristic, not a probability.</p></div><span class="tag">${R.indicators.length} fired</span></div>
  <section class="card panel-card solid-read"><h2>Fired</h2>${reasonsList(R.indicators)}</section>
  <div class="grid2">
    <section class="card panel-card solid-read"><h2>Links (extracted, never fetched)</h2>${links.length ? `<div class="scroll"><table><thead><tr><th>host</th><th>shown text</th></tr></thead><tbody>${links.slice(0, 40).map(l => `<tr><td class="num">${esc(l.host)}</td><td>${esc(l.text || "(plain text URL)")}</td></tr>`).join("")}</tbody></table></div>` : `<p class="note">No links.</p>`}</section>
    <section class="card panel-card solid-read"><h2>Attachments</h2>${atts.length ? `<table><tbody>${atts.map(a => `<tr><td>${esc(a.filename || "(unnamed)")}</td><td class="note">${esc(a.content_type)}</td></tr>`).join("")}</tbody></table>` : `<p class="note">No attachments.</p>`}</section>
  </div>
  <section class="card panel-card solid-read"><h2>All weights</h2><div class="scroll"><table><thead><tr><th></th><th>indicator</th><th>weight</th><th>meaning</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}
const KEY = new Set(["from", "reply-to", "return-path", "received", "authentication-results", "dkim-signature", "received-spf", "arc-seal", "arc-message-signature", "arc-authentication-results", "message-id", "x-mailer"]);
function headers() {
  const flagged = {};
  R.indicators.forEach(i => { if (i.line) (flagged[i.line] = flagged[i.line] || []).push(i.title) });
  (R.auth.dkim || []).forEach(d => { if (d.offline && (d.offline.body_hash === "fail" || d.offline.signature === "fail")) (flagged[d.offline.line] = flagged[d.offline.line] || []).push("DKIM check failed") });
  const body = R.headers.map(h => {
    const idx = h.raw.indexOf(":"), name = idx >= 0 ? h.raw.slice(0, idx) : h.raw, rest = idx >= 0 ? h.raw.slice(idx) : "";
    const f = flagged[h.line], cls = f ? "h flag" : KEY.has(h.name.toLowerCase()) ? "h key" : "h";
    return `<span class="${cls}"${f ? ` title="${esc(f.join("; "))}"` : ""}><span class="ln">${h.line}</span><span class="n">${esc(name)}</span>${esc(rest)}</span>`;
  }).join("");
  return `<div class="head"><div><h1>Raw headers</h1><p class="sub">Key headers are shaded; red rows are cited by an indicator (hover for which). Shown as text only.</p></div><span class="tag">${R.headers.length} fields</span></div>
  <section class="card panel-card solid-read"><pre class="raw">${body}</pre></section>`;
}
const VIEWS = {overview, auth, hops, indicators, headers};
function show(name, keepHash) {
  const cur = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view${keepHash ? "" : " anim"}">${VIEWS[cur]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === cur ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", "#" + cur) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""


def to_html(report: Report) -> str:
    data = json.dumps(report.to_dict(), sort_keys=True, ensure_ascii=True)
    data = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return TEMPLATE.replace("__DATA__", data)
