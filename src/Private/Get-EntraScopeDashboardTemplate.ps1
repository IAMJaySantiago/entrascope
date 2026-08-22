function Get-EntraScopeDashboardTemplate {
    <#
    .SYNOPSIS
        Returns the dashboard's stylesheet and script as literal strings.

    .DESCRIPTION
        The CSS and JavaScript are constants - they never vary with the findings - so they live
        here, apart from the code that assembles the report. That keeps the assembly function
        readable as *structure* rather than as a wall of styling.

        BOTH ARE SINGLE-QUOTED HERE-STRINGS - @'...'@ - AND THAT IS LOAD-BEARING.
        A double-quoted here-string would have PowerShell expand anything starting with $ and
        interpret the braces. CSS and JavaScript are full of both:

            $ in JavaScript variable names ($, $$, template literals)
            { } in every CSS rule and every JS block

        With @"..."@ this file would either throw at parse time or, far worse, silently produce
        mangled CSS. The single-quoted form emits every character exactly as written.

        The closing '@ must sit at column 0 with nothing before it, or PowerShell does not
        recognise the end of the string.

        VALUES THAT VARY - the ring's angles, for instance - are NOT interpolated in here. They
        are passed as inline CSS custom properties on the elements themselves, so this template
        stays a true constant.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $style = @'
  @property --sweep   { syntax: '<angle>';      initial-value: 0deg; inherits: false; }
  @property --glow-x  { syntax: '<percentage>'; initial-value: 50%;  inherits: false; }
  @property --glow-y  { syntax: '<percentage>'; initial-value: 0%;   inherits: false; }

  :root {
    color-scheme: light;
    --surface:#fcfcfb; --ink:#0b0b0b; --ink-2:#52514e; --ink-muted:#898781;
    --grid:#e1e0d9; --axis:#c3c2b7; --border:rgba(11,11,11,.10);
    --risk:#d03b3b; --warning:#fab219; --warn-ink:#7d5400; --info:#898781;
    --risk-wash:rgba(208,59,59,.065); --chrome:rgba(250,250,248,.80);
    --seg-ink:#ffffff; --glow:rgba(11,11,11,.045); --mood:42,120,214;
    --lift: 0 1px 2px rgba(11,11,11,.04), 0 8px 24px -6px rgba(11,11,11,.10), 0 24px 48px -20px rgba(11,11,11,.12);
  }
  @media (prefers-color-scheme: dark) {
    :root:not([data-theme="light"]) {
      color-scheme: dark;
      --surface:#1a1a19; --ink:#fff; --ink-2:#c3c2b7; --ink-muted:#898781;
      --grid:#2c2c2a; --axis:#383835; --border:rgba(255,255,255,.12);
      --warn-ink:#fab219; --risk-wash:rgba(208,59,59,.13);
      --chrome:rgba(14,14,13,.78); --glow:rgba(255,255,255,.055); --mood:57,135,229;
      --lift: 0 1px 2px rgba(0,0,0,.5), 0 8px 24px -6px rgba(0,0,0,.55), 0 24px 48px -20px rgba(0,0,0,.6);
    }
  }
  :root[data-theme="dark"] {
    color-scheme: dark;
    --surface:#1a1a19; --ink:#fff; --ink-2:#c3c2b7; --ink-muted:#898781;
    --grid:#2c2c2a; --axis:#383835; --border:rgba(255,255,255,.12);
    --warn-ink:#fab219; --risk-wash:rgba(208,59,59,.13);
    --chrome:rgba(14,14,13,.78); --glow:rgba(255,255,255,.055); --mood:57,135,229;
    --lift: 0 1px 2px rgba(0,0,0,.5), 0 8px 24px -6px rgba(0,0,0,.55), 0 24px 48px -20px rgba(0,0,0,.6);
  }

  * { box-sizing:border-box; }
  html { scroll-behavior:smooth; scroll-padding-top:120px; }
  body {
    margin:0; color:var(--ink); background:#f2f2f0;
    font-family:system-ui,-apple-system,"Segoe UI",sans-serif;
    font-size:16px; line-height:1.55; -webkit-font-smoothing:antialiased;
  }
  body::before {
    content:''; position:fixed; inset:0; z-index:-1; transition:background 1.1s ease;
    background:
      radial-gradient(1100px 720px at 12% -8%, rgba(var(--mood),.13), transparent 62%),
      radial-gradient(900px 620px at 92% 6%,   rgba(var(--mood),.07), transparent 58%),
      radial-gradient(760px 760px at 72% 98%,  rgba(var(--mood),.05), transparent 60%),
      linear-gradient(178deg,#f6f6f4,#eeeeec 55%,#e9e9e7);
  }
  @media (prefers-color-scheme: dark) {
    :root:not([data-theme="light"]) body { background:#080808; }
    :root:not([data-theme="light"]) body::before {
      background:
        radial-gradient(1100px 720px at 12% -8%, rgba(var(--mood),.19), transparent 62%),
        radial-gradient(900px 620px at 92% 6%,   rgba(var(--mood),.11), transparent 58%),
        radial-gradient(760px 760px at 72% 98%,  rgba(var(--mood),.08), transparent 60%),
        linear-gradient(178deg,#0c0c0c,#0a0a0a 55%,#070707);
    }
  }
  :root[data-theme="dark"] body { background:#080808; }
  :root[data-theme="dark"] body::before {
    background:
      radial-gradient(1100px 720px at 12% -8%, rgba(var(--mood),.19), transparent 62%),
      radial-gradient(900px 620px at 92% 6%,   rgba(var(--mood),.11), transparent 58%),
      radial-gradient(760px 760px at 72% 98%,  rgba(var(--mood),.08), transparent 60%),
      linear-gradient(178deg,#0c0c0c,#0a0a0a 55%,#070707);
  }

  .wrap { max-width:1140px; margin:0 auto; padding:0 28px; }

  .progress {
    position:fixed; inset:0 0 auto 0; height:2.5px; z-index:60;
    background:linear-gradient(90deg,var(--risk),var(--warning) 42%,rgba(var(--mood),.9));
    transform:scaleX(0); transform-origin:0 50%;
  }
  @keyframes progress-grow { from { transform:scaleX(0); } to { transform:scaleX(1); } }
  @supports (animation-timeline: scroll()) {
    .progress { animation:progress-grow linear both; animation-timeline:scroll(root block); }
  }

  .sticky {
    position:sticky; top:0; z-index:40; background:var(--chrome);
    backdrop-filter:saturate(180%) blur(20px); -webkit-backdrop-filter:saturate(180%) blur(20px);
    border-bottom:1px solid transparent; transition:border-color .3s ease;
  }
  .sticky.stuck { border-bottom-color:var(--border); }
  .sticky-inner {
    max-width:1140px; margin:0 auto; padding:12px 28px; display:flex;
    align-items:center; gap:14px; font-size:13.5px; color:var(--ink-muted);
  }
  .sticky-title { font-weight:590; color:var(--ink); }
  .strip { height:0; overflow:hidden; transition:height .36s cubic-bezier(.22,.61,.24,1); }
  .strip.show { height:44px; }
  .strip-inner { max-width:1140px; margin:0 auto; padding:0 28px 12px; display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  .s-item {
    display:inline-flex; align-items:center; gap:7px; white-space:nowrap; font-size:13px;
    color:var(--ink-2); background:transparent; border:1px solid transparent; border-radius:999px;
    padding:4px 11px; font-family:inherit; cursor:pointer; transition:background .18s ease, border-color .18s ease;
  }
  .s-item:hover { background:var(--glow); border-color:var(--border); }
  .s-item b { font-weight:660; color:var(--ink); font-variant-numeric:tabular-nums; }
  .s-item.risk b { color:var(--risk); }
  .s-total { margin-left:auto; color:var(--ink-muted); font-size:13px; white-space:nowrap; }
  .dot { width:9px; height:9px; border-radius:50%; flex:none; }

  .hero { padding:92px 0 56px; display:grid; grid-template-columns:1fr auto; gap:56px; align-items:center; }
  .eyebrow { font-size:12px; font-weight:630; letter-spacing:.09em; text-transform:uppercase; color:var(--ink-muted); margin-bottom:18px; }
  h1 { font-size:clamp(34px,5vw,55px); font-weight:665; letter-spacing:-.033em; line-height:1.07; margin:0 0 20px; max-width:18ch; }
  .hero-sub { font-size:18px; color:var(--ink-2); max-width:52ch; margin:0; }
  .hero-meta {
    display:flex; flex-wrap:wrap; gap:8px 26px; font-size:13.5px; color:var(--ink-muted);
    padding-top:22px; margin-top:32px; border-top:1px solid var(--border); grid-column:1/-1;
  }
  .hero-meta b { font-weight:560; color:var(--ink-2); }

  .ring-wrap { position:relative; width:190px; height:190px; flex:none; }
  .ring {
    position:absolute; inset:0; border-radius:50%; --sweep:360deg;
    background:conic-gradient(var(--risk) 0 var(--risk-deg), var(--warning) var(--risk-deg) var(--warn-deg), var(--info) var(--warn-deg) 360deg);
    -webkit-mask:
      radial-gradient(farthest-side, transparent calc(100% - 15px), #000 calc(100% - 14px)),
      conic-gradient(#000 var(--sweep), transparent 0);
    -webkit-mask-composite:source-in;
    mask:
      radial-gradient(farthest-side, transparent calc(100% - 15px), #000 calc(100% - 14px)),
      conic-gradient(#000 var(--sweep), transparent 0);
    mask-composite:intersect;
  }
  .js-anim .ring { --sweep:0deg; transition:--sweep 1.5s cubic-bezier(.22,.61,.24,1) .15s; }
  .js-anim .ring.in { --sweep:360deg; }
  .ring-mid { position:absolute; inset:0; display:grid; place-content:center; text-align:center; }
  .ring-num { font-size:46px; font-weight:670; letter-spacing:-.04em; line-height:1; color:var(--risk); }
  .ring-cap { font-size:11.5px; font-weight:600; letter-spacing:.07em; text-transform:uppercase; color:var(--ink-muted); margin-top:7px; }

  .panel,.tile { background:var(--surface); border:1px solid var(--border); border-radius:16px; box-shadow:var(--lift); position:relative; }
  .spot::after {
    content:''; position:absolute; inset:0; border-radius:inherit; pointer-events:none;
    background:radial-gradient(380px circle at var(--glow-x) var(--glow-y), var(--glow), transparent 62%);
    opacity:0; transition:opacity .35s ease;
  }
  .spot:hover::after { opacity:1; }

  .tiles { display:grid; grid-template-columns:repeat(auto-fit,minmax(184px,1fr)); gap:16px; }
  .tile {
    padding:22px 24px; text-align:left; font:inherit; color:inherit; cursor:pointer;
    transition:transform .3s cubic-bezier(.22,.61,.24,1), box-shadow .3s ease;
  }
  .tile:hover { transform:translateY(-4px); box-shadow:0 2px 4px rgba(11,11,11,.05),0 16px 34px -8px rgba(11,11,11,.16),0 36px 60px -28px rgba(11,11,11,.18); }
  .tile:focus-visible { outline:2px solid var(--ink); outline-offset:3px; }
  .tile.is-risk { background:var(--risk-wash); border-color:rgba(208,59,59,.32); }
  .tile-label { display:flex; align-items:center; gap:8px; font-size:13px; font-weight:545; color:var(--ink-2); }
  .tile-value { font-size:44px; font-weight:655; letter-spacing:-.035em; line-height:1; margin-top:12px; }
  .tile.is-risk .tile-value { color:var(--risk); }
  .tile-foot { font-size:12.5px; color:var(--ink-muted); margin-top:8px; display:flex; align-items:center; gap:6px; }
  .tile-go { opacity:0; transform:translateX(-4px); transition:opacity .25s ease, transform .25s ease; }
  .tile:hover .tile-go { opacity:1; transform:none; }

  .story { display:grid; grid-template-columns:.92fr 1.08fr; gap:60px; align-items:start; margin-top:40px; }
  .story-visual { position:sticky; top:116px; }
  .step { min-height:78vh; display:flex; flex-direction:column; justify-content:center; max-width:42ch; }
  .step-eyebrow { font-size:12px; font-weight:630; letter-spacing:.09em; text-transform:uppercase; margin-bottom:15px; color:var(--risk); }
  .step-eyebrow.warning { color:var(--warn-ink); }
  .step-eyebrow.neutral { color:var(--ink-muted); }
  .step h2 { font-size:clamp(25px,3.2vw,37px); font-weight:645; letter-spacing:-.029em; line-height:1.15; margin:0 0 17px; }
  .step p { font-size:17.5px; color:var(--ink-2); margin:0; }
  .js-anim .step { opacity:.22; transition:opacity .55s ease; }
  .js-anim .step.live { opacity:1; }

  .chart-card { padding:26px 28px 18px; }
  .chart-cap { font-size:12.5px; color:var(--ink-muted); margin:2px 0 16px; min-height:1.4em; }
  svg { display:block; width:100%; height:auto; overflow:visible; }
  .bar-label { font-size:13px; fill:var(--ink-2); transition:fill .45s ease; }
  .bar-tick { font-size:12px; fill:var(--ink-muted); font-variant-numeric:tabular-nums; }
  .seg-label { font-size:11.5px; font-weight:655; fill:var(--seg-ink); font-variant-numeric:tabular-nums; }
  .row { transition:opacity .5s ease; }
  .row.dim { opacity:.2; }
  .row.dim .bar-label { fill:var(--ink-muted); }
  .js-anim .bar { transform:scaleX(0); transform-origin:240px 0; transition:transform .75s cubic-bezier(.22,.61,.24,1); }
  .js-anim .in .bar { transform:scaleX(1); }
  .js-anim .seg-label { opacity:0; transition:opacity .3s ease-out .5s; }
  .js-anim .in .seg-label { opacity:1; }

  section { padding:8px 0; }
  .sec-head { display:flex; align-items:baseline; justify-content:space-between; gap:20px; margin-bottom:18px; flex-wrap:wrap; }
  h3 { font-size:20px; font-weight:625; letter-spacing:-.018em; margin:0; }
  .sec-note { color:var(--ink-muted); font-size:13px; }
  .legend { display:flex; gap:18px; flex-wrap:wrap; }
  .legend span { display:flex; align-items:center; gap:7px; font-size:12.5px; color:var(--ink-2); }

  .risk-item { padding:20px 24px; display:flex; gap:16px; align-items:flex-start; border-bottom:1px solid var(--grid); }
  .risk-item:last-child { border-bottom:none; }
  .risk-name { font-weight:590; font-size:15px; }
  .risk-body { flex:1; min-width:0; }
  .risk-finding { color:var(--ink-2); font-size:14.5px; margin-top:3px; }
  .cat { font-size:12.5px; color:var(--ink-muted); margin-top:5px; }
  .chip {
    display:inline-flex; align-items:center; gap:5px; flex:none; font-size:10.5px; font-weight:665;
    letter-spacing:.045em; text-transform:uppercase; padding:4px 9px; border-radius:999px; margin-top:2px; white-space:nowrap;
  }
  .chip-risk { background:rgba(208,59,59,.13); color:var(--risk); }
  .chip-warning { background:rgba(250,178,25,.18); color:var(--warn-ink); }
  .chip-info { background:rgba(137,135,129,.15); color:var(--ink-2); }

  .filters { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:14px; }
  .fbtn {
    font:inherit; font-size:13px; font-weight:535; padding:7px 15px; border-radius:999px; cursor:pointer;
    background:var(--surface); color:var(--ink-2); border:1px solid var(--border); transition:background .15s ease,color .15s ease;
  }
  .fbtn:hover { background:var(--grid); }
  .fbtn[aria-pressed="true"] { background:var(--ink); color:var(--surface); border-color:var(--ink); }
  .search {
    font:inherit; font-size:13px; padding:7px 13px; border-radius:9px; border:1px solid var(--border);
    background:var(--surface); color:var(--ink); margin-left:auto; min-width:230px;
  }
  .tbl-scroll { overflow-x:auto; view-transition-name:findings-table; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th {
    text-align:left; font-weight:570; font-size:11.5px; color:var(--ink-muted); text-transform:uppercase;
    letter-spacing:.05em; padding:13px 18px; border-bottom:1px solid var(--axis); white-space:nowrap;
  }
  td { padding:13px 18px; border-bottom:1px solid var(--grid); vertical-align:top; }
  tr:last-child td { border-bottom:none; }
  td.obj { font-weight:550; white-space:nowrap; }
  td.mod { color:var(--ink-muted); font-size:13px; white-space:nowrap; }
  .empty { padding:34px 18px; text-align:center; color:var(--ink-muted); font-size:14px; }

  footer { margin-top:34px; padding:34px 0 90px; border-top:1px solid var(--border); color:var(--ink-muted); font-size:13px; line-height:1.75; }
  code { font-family:ui-monospace,"Cascadia Code",Consolas,monospace; font-size:12.5px; }

  .js-anim .reveal { opacity:0; transform:scale(.972) translateY(16px); transition:opacity .6s ease-out, transform .6s cubic-bezier(.22,.61,.24,1); }
  .js-anim .reveal.in { opacity:1; transform:none; }

  @media (max-width:940px) {
    .hero { grid-template-columns:1fr; gap:34px; }
    .story { grid-template-columns:1fr; gap:24px; }
    .story-visual { position:sticky; top:108px; order:-1; }
    .step { min-height:62vh; }
  }
  @media (prefers-reduced-motion: reduce) {
    html { scroll-behavior:auto; }
    .progress { display:none; }
    .js-anim .reveal, .js-anim .reveal.in { opacity:1 !important; transform:none !important; transition:none !important; }
    .js-anim .bar { transform:scaleX(1) !important; transition:none !important; }
    .js-anim .seg-label, .js-anim .step { opacity:1 !important; transition:none !important; }
    .js-anim .ring { --sweep:360deg !important; transition:none !important; }
    .row.dim { opacity:1 !important; }
    .strip, .tile, body::before { transition:none !important; }
    .tile:hover { transform:none; }
  }
  @media print {
    .sticky, .filters, .progress { display:none !important; }
    body::before { display:none !important; }
    body { background:#fff !important; }
    .js-anim .reveal, .reveal { opacity:1 !important; transform:none !important; }
    .js-anim .bar { transform:scaleX(1) !important; }
    .js-anim .seg-label, .js-anim .step { opacity:1 !important; }
    .js-anim .ring { --sweep:360deg !important; }
    .row.dim { opacity:1 !important; }
    .story { display:block; }
    .story-visual { position:static; }
    .step { min-height:0; padding:26px 0; break-inside:avoid; }
    .panel, .tile { box-shadow:none !important; break-inside:avoid; }
    tr { break-inside:avoid; }
  }
'@

    $script = @'
document.documentElement.classList.add('js-anim');

const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const $  = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

/* Reveals replay in both directions, so a second pass down the page is as alive as the first. */
const revealTargets = $$('.reveal');
if (reduced || !('IntersectionObserver' in window)) {
  revealTargets.forEach(el => el.classList.add('in'));
} else {
  const io = new IntersectionObserver(es => {
    es.forEach(e => e.target.classList.toggle('in', e.isIntersecting));
  }, { rootMargin: '0px 0px -10% 0px', threshold: .12 });
  revealTargets.forEach(el => io.observe(el));
}

/* The condensed stat strip appears exactly as the full tiles leave the viewport. */
const strip = $('#strip');
const tilesSection = $('#tiles-section');
if (strip && tilesSection && 'IntersectionObserver' in window) {
  new IntersectionObserver(([e]) => strip.classList.toggle('show', !e.isIntersecting),
    { rootMargin: '-56px 0px 0px 0px', threshold: 0 }).observe(tilesSection);
}
const sticky = $('#sticky');
const onScroll = () => sticky.classList.toggle('stuck', scrollY > 90);
addEventListener('scroll', onScroll, { passive: true });
onScroll();

/* Scrollytelling: whichever narrative step is in the centre band drives the pinned chart. */
const steps = $$('.step');
const rows  = $$('.row');
const cap   = $('#chart-cap');
const moods = { risk: '208,59,59', warning: '250,178,25', neutral: '42,120,214' };

function setStep(step) {
  const key = step.dataset.key;
  steps.forEach(s => s.classList.toggle('live', s === step));
  rows.forEach(r => r.classList.toggle('dim', key !== 'all' && r.dataset.key !== key));
  if (cap) cap.textContent = step.dataset.cap || '';
  document.documentElement.style.setProperty('--mood', moods[step.dataset.tone] || moods.neutral);
}

if (steps.length) {
  if (reduced || !('IntersectionObserver' in window)) {
    steps.forEach(s => s.classList.add('live'));
    rows.forEach(r => r.classList.remove('dim'));
  } else {
    /* rootMargin crops the observer to roughly the centre 10% of the screen, so exactly one
       step is current at a time and the chart never flickers between two of them. */
    const stepObserver = new IntersectionObserver(entries => {
      entries.forEach(entry => { if (entry.isIntersecting) setStep(entry.target); });
    }, { rootMargin: '-45% 0px -45% 0px', threshold: 0 });
    steps.forEach(s => stepObserver.observe(s));
    setStep(steps[0]);
  }
}

/* Cursor spotlight across the window faces. Pointer-fine only - meaningless on touch. */
if (!reduced && matchMedia('(pointer: fine)').matches) {
  $$('.spot').forEach(el => {
    el.addEventListener('pointermove', ev => {
      const r = el.getBoundingClientRect();
      el.style.setProperty('--glow-x', ((ev.clientX - r.left) / r.width  * 100) + '%');
      el.style.setProperty('--glow-y', ((ev.clientY - r.top)  / r.height * 100) + '%');
    }, { passive: true });
  });
}

/* Findings table: filter + search, morphing between states where the browser supports it. */
const trs    = $$('#tbl tbody tr');
const fbtns  = $$('.fbtn');
const search = $('.search');
const empty  = $('#empty');
let severity = 'all';

function paint() {
  const q = search ? search.value.trim().toLowerCase() : '';
  let shown = 0;
  trs.forEach(r => {
    const show = (severity === 'all' || r.dataset.sev === severity) &&
                 (!q || r.textContent.toLowerCase().includes(q));
    r.hidden = !show;
    if (show) shown++;
  });
  if (empty) empty.hidden = shown > 0;
  fbtns.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.sev === severity)));
}

function setSeverity(sev) {
  severity = sev;
  /* startViewTransition morphs surviving rows into their new positions instead of repainting.
     Progressive enhancement: without it, the update is simply instant. */
  if (document.startViewTransition && !reduced) document.startViewTransition(paint);
  else paint();
}

fbtns.forEach(b => b.addEventListener('click', () => setSeverity(b.dataset.sev)));
if (search) search.addEventListener('input', paint);

/* Tiles and strip chips anchor into the findings table, pre-filtered. */
$$('[data-jump]').forEach(el => {
  el.addEventListener('click', () => {
    setSeverity(el.dataset.jump);
    const target = $('#findings');
    if (target) target.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'start' });
  });
});
'@

    return @{
        Style  = $style
        Script = $script
    }
}
