'use strict';

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const esc = (value) =>
  String(value ?? '').replace(
    /[&<>"']/g,
    (c) =>
      ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;',
      })[c],
  );
const fmt = (value) => value.toLocaleString('en-US');
const DAY = 86400000;
const china = (ms) => new Date(ms + 8 * 3600000).toISOString();
const day = (ms) => Math.floor((ms + 8 * 3600000) / DAY);
const dateTime = (ms) => china(ms).slice(0, 16).replace('T', ' ');
const CVE = /^CVE-(\d{4})-(\d{4,19})$/;
const paths = {
  activity: 'M2 12h5l4-9 4 18 3-9h4',
  bookmark: 'M6 3h12a1 1 0 0 1 1 1v17l-7-4.5L5 21V4a1 1 0 0 1 1-1z',
  database: 'M20 6c0 4-16 4-16 0s16-4 16 0v12c0 4-16 4-16 0V6M4 12c0 4 16 4 16 0',
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  globe:
    'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2c-5.5 5.5-5.5 14.5 0 20 5.5-5.5 5.5-14.5 0-20Z',
  moon: 'M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z',
  sun: 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5',
  refresh: 'M20 7v5h-5M4 17v-5h5M20 11a8 8 0 0 0-14-4M4 13a8 8 0 0 0 14 4',
  calendar: 'M5 5h14q2 0 2 2v12q0 2-2 2H5q-2 0-2-2V7q0-2 2-2M7 3v4M17 3v4M3 10h18',
  download: 'M4 15v4q0 1 2 1h12q2 0 2-1v-4M12 3v12m-5-5 5 5 5-5',
  info: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 11v5m0-9v.3',
  search: 'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0M16 16l5 5',
  shield: 'M12 2 3.5 5v6q0 6 8.5 11 8.5-5 8.5-11V5zM12 8v4m0 3v.2',
  wrench: 'M21 8a6 6 0 0 1-8 6L6 21a2.1 2.1 0 0 1-3-3l7-7a6 6 0 0 1 7-8l-4 4 4 4 4-4z',
  flame: 'M12 22c5 0 8-3.5 8-8 0-2.5-1.5-5-4-7a6 6 0 0 1-2 4 10 10 0 0 0-5-9c2 6-5 8-5 13 0 4 3.5 7 8 7z',
  down: 'm6 9 6 6 6-6',
  prev: 'm15 6-6 6 6 6',
  next: 'm9 6 6 6-6 6',
  sort: 'M8 20V4L4 8m12-4v16l4-4',
  order: 'M9 5h12M9 11h9M9 17h6M4 4v16l-3-3m3 3 3-3',
  copy: 'M10 9h9q2 0 2 2v8q0 2-2 2h-9q-2 0-2-2v-8q0-2 2-2M5 15a2 2 0 0 1-2-2V5q0-2 2-2h9q2 0 2 2v1',
  clock: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2',
  check: 'm5 12 4 4 10-10',
  done: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M8 12l3 3 5-6',
  file: 'M5 3h9l5 5v13H5zM14 3v5h5M9 12h6m-6 4h6',
  x: 'M6 6l12 12M6 18 18 6',
  external: 'M14 4h6v6m0-6-10 10m0-9H4v15h15v-6',
};
const icon = (id, cls = '') =>
  '<svg class="i ' + cls + '" viewBox="0 0 24 24" aria-hidden="true"><path d="' + paths[id] + '"/></svg>';
$$('[data-icon]').forEach((el) => {
  el.outerHTML = icon(el.dataset.icon);
});

function read(key, fallback) {
  try {
    return JSON.parse(localStorage.getItem('vs:' + key)) ?? fallback;
  } catch {
    return fallback;
  }
}
function save(key, value) {
  try {
    localStorage.setItem('vs:' + key, JSON.stringify(value));
    return true;
  } catch {
    return false;
  }
}
let ui = read('language', 'zh-CN') === 'en' ? languages.en : languages['zh-CN'];
function message(el, key) {
  el.dataset.i18n = key;
  el.textContent = ui[key];
}
function pageTitle() {
  const title = savedPage ? ui.saved : ui.heading;
  $('#page-title').textContent = title;
  document.title = 'VulnScope · ' + title;
}
function localize() {
  document.documentElement.lang = ui.lang;
  $('meta[name=description]').content = ui.description;
  $('#query').placeholder = ui.placeholder;
  $$('[data-i18n]').forEach((el) => (el.textContent = ui[el.dataset.i18n]));
  $$('[data-label]').forEach((el) => el.setAttribute('aria-label', ui[el.dataset.label]));
  $$('[data-title]').forEach((el) => (el.title = ui[el.dataset.title]));
  $$('.language').forEach((btn) => {
    btn.lang = ui.lang === 'en' ? 'zh-CN' : 'en';
    btn.querySelector('span').textContent = btn.lang === 'en' ? 'English' : '中文';
    btn.ariaLabel = btn.title = ui.switchTo;
  });
  pageTitle();
  theme(document.documentElement.dataset.theme === 'dark');
  controls();
  if (info) {
    showTimestamp();
    if (chart.length) renderSummary();
    if (!$('.paginator').hidden) render();
  }
  if (modal.open) redrawDialog();
}
function switchLanguage() {
  ui = ui === languages.en ? languages['zh-CN'] : languages.en;
  save('language', ui.lang);
  $('#toast').hidden = true;
  localize();
}
$$('.language').forEach((button) => button.addEventListener('click', switchLanguage));

function theme(dark) {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  $('#theme').innerHTML = icon(dark ? 'sun' : 'moon');
  $('#theme').ariaLabel = $('#theme').title = dark ? ui.light : ui.dark;
}
document.documentElement.dataset.theme = read('dark', false) ? 'dark' : 'light';
$('#theme').onclick = () => {
  const dark = document.documentElement.dataset.theme !== 'dark';
  theme(dark);
  save('dark', dark);
};

// 数据包仅传送压缩的 JSON，使用本地脚本加载以兼容 file: 预览。
const requests = new Map();
let info,
  latest = [],
  archive,
  scope = [],
  results = [],
  savedPage = false,
  revision = 0;
const favorites = new Map(read('bookmarks', []));
const pending = new Map();
async function VulnData(key, text) {
  const request = pending.get(key);
  if (!request) return;
  try {
    const bytes = Uint8Array.from(atob(text), (ch) => ch.charCodeAt(0));
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
    request.resolve(await new Response(stream).json());
  } catch (e) {
    request.reject(e);
  } finally {
    pending.delete(key);
  }
}
function load(key) {
  if (!/^(latest|archive-\d+|\d{4}-\d+)$/.test(key)) throw Error('数据路径无效');
  if (requests.has(key)) return requests.get(key);
  const task = new Promise((resolve, reject) => {
    pending.set(key, { resolve, reject });
    const script = document.createElement('script');
    script.src =
      'data/' + key + '.js?v=' + (key === 'latest' ? Math.floor(Date.now() / 60000) : info?.generated);
    script.onload = () => script.remove();
    script.onerror = () => {
      pending.delete(key);
      script.remove();
      reject(Error('加载数据失败'));
    };
    document.head.append(script);
  }).catch((err) => {
    requests.delete(key);
    throw err;
  });
  requests.set(key, task);
  return task;
}
async function details(id) {
  const [, year, num] = CVE.exec(id);
  const key = year + '-' + num.slice(0, -3);
  const batch = await load(key);
  if (requests.size > 24) {
    const old = [...requests.keys()].find((k) => /^\d/.test(k));
    requests.delete(old);
  }
  return batch[id];
}
async function historyRows() {
  if (!archive) {
    const batches = await Promise.all(info.batches.map(load));
    archive = latest.concat(...batches);
  }
  return archive;
}

// 索引依次为编号、披露时间、产品、厂商、CWE、分数、修复类别、KEV 标志、原始标题。
const colors = ['critical', 'high', 'medium', 'low', 'unknown'];
const level = (score) =>
  score == null || score === 0 ? 4 : score >= 9 ? 0 : score >= 7 ? 1 : score >= 4 ? 2 : 3;
function title(row, text = ui) {
  const product = row[2] || row[3];
  const type = text.cwe[row[4].slice(4)];
  if (text.lang === 'en') {
    if (product && type) return product + ' – ' + type;
    return row[8] || (product || row[0]) + ' – ' + (type || 'Security Vulnerability');
  }
  if (product && type) return product + ' ' + type + '漏洞';
  return row[8] || (product || row[0]) + ' ' + (type || '安全') + '漏洞';
}
function badge(score) {
  const i = level(score);
  return (
    '<span class="badge l' +
    i +
    '">' +
    ui.labels[i] +
    (score != null ? '<b>' + score.toFixed(1) + '</b>' : '') +
    '</span>'
  );
}
function remedy(code) {
  return (
    '<span class="fix fix' +
    code +
    '">' +
    icon(['clock', 'done', 'done', 'shield', 'file'][code]) +
    ui.fixes[code] +
    '</span>'
  );
}
function bookmark(id) {
  const marked = favorites.has(id);
  const label = (marked ? ui.unbookmark : ui.bookmark) + ' ' + id;
  return (
    '<button class="mark icon-btn" data-save="' +
    id +
    '" aria-pressed="' +
    marked +
    '" aria-label="' +
    label +
    '" title="' +
    label +
    '">' +
    icon('bookmark') +
    '</button>'
  );
}

const defaults = { period: 7, severity: -1, remedy: -1, order: 'recent', kev: false, page: 1 };
const state = { ...defaults };
function collapse() {
  $$('.menu').forEach((el) => {
    el.hidden = true;
    el.previousElementSibling.setAttribute('aria-expanded', 'false');
  });
}
function controls() {
  const choices = {
    period: [
      'calendar',
      ui.period,
      [
        [7, ui.days(7)],
        [14, ui.days(14)],
        [30, ui.days(30)],
        [0, ui.allTime],
      ],
    ],
    severity: ['shield', ui.severity, [[-1, ui.allLevels], ...ui.labels.map((v, i) => [i, v])]],
    remedy: ['wrench', ui.remedy, [[-1, ui.allFixes], ...ui.fixes.map((v, i) => [i, v])]],
    order: [
      'order',
      ui.sort,
      [
        ['recent', ui.recent],
        ['date', ui.newest],
        ['early', ui.oldest],
        ['score', ui.highest],
        ['lowest', ui.lowest],
      ],
    ],
  };
  for (const [key, [glyph, label, opts]] of Object.entries(choices)) {
    const chosen = state[key] === -1 ? label : opts.find(([v]) => v === state[key])[1];
    const active = ['severity', 'remedy'].includes(key) && state[key] !== -1;
    const hint = key === 'order' && state.order === 'recent' ? ui.sortHint : label;
    const div = $('#' + key);
    div.innerHTML =
      '<button class="control' +
      (active ? ' selected' : '') +
      '" aria-label="' +
      label +
      (ui.lang === 'en' ? ', ' : '，') +
      chosen +
      '" title="' +
      hint +
      '" aria-expanded="false" aria-haspopup="menu">' +
      icon(glyph) +
      chosen +
      icon('down', 'arrow') +
      '</button><div class="menu" hidden role="menu">' +
      opts
        .map(
          ([v, name], i) =>
            '<button role="menuitemradio" aria-checked="' +
            (state[key] === v) +
            '" data-option="' +
            i +
            '">' +
            name +
            (state[key] === v ? icon('check') : '') +
            '</button>',
        )
        .join('') +
      '</div>';
    const [btn, menu] = div.children;
    btn.onclick = () => {
      const open = menu.hidden;
      collapse();
      if (open) {
        menu.hidden = false;
        btn.setAttribute('aria-expanded', 'true');
        menu.querySelector('[aria-checked=true]').focus({ preventScroll: true });
      }
    };
    menu.onclick = (e) => {
      const option = e.target.closest('[data-option]');
      if (!option) return;
      state[key] = opts[+option.dataset.option][0];
      state.page = 1;
      controls();
      $('#' + key + ' button').focus({ preventScroll: true });
      refresh();
    };
    menu.onkeydown = (e) => {
      const items = [...menu.children];
      if (e.key === 'Escape') {
        collapse();
        btn.focus();
      }
      if (['ArrowDown', 'ArrowUp'].includes(e.key)) {
        e.preventDefault();
        items[
          (items.indexOf(e.target) + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length
        ].focus();
      }
    };
  }
  $('#exploited').setAttribute('aria-pressed', state.kev);
  $('#period').hidden = savedPage;
}
document.addEventListener('click', (e) => {
  if (!e.target.closest('.dropdown')) collapse();
});
document.addEventListener('focusin', (e) => {
  if (!e.target.closest('.dropdown')) collapse();
});
document.addEventListener('keydown', (e) => {
  if (e.key === '/' && !$('#dialog').open && e.target !== $('#query') && !e.metaKey && !e.ctrlKey) {
    e.preventDefault();
    $('#query').focus();
  }
});
let typing;
$('#query').oninput = () => {
  clearTimeout(typing);
  state.page = 1;
  typing = setTimeout(refresh, 140);
};
$('#exploited').onclick = () => {
  state.kev = !state.kev;
  state.page = 1;
  controls();
  refresh();
};
$('#reset').onclick = () => {
  Object.assign(state, { ...defaults, period: state.period });
  $('#query').value = '';
  controls();
  refresh();
};
$$('[data-sort]').forEach(
  (btn) =>
    (btn.onclick = () => {
      const key = btn.dataset.sort;
      state.order = state.order === key ? (key === 'date' ? 'early' : 'lowest') : key;
      state.page = 1;
      controls();
      refresh();
    }),
);

let chart = [];
let counts = [];
$$('.chart-switch button').forEach(
  (button) =>
    (button.onclick = () => {
      $$('.chart-switch button').forEach((item) => item.setAttribute('aria-pressed', item === button));
      $('.summary').classList.toggle(
        'show-distribution',
        button.getAttribute('aria-controls') === 'distribution',
      );
    }),
);
function summary() {
  const end = day(info.generated);
  counts = ui.labels.map(() => 0);
  const daily = !savedPage && state.period > 0;
  let start = daily ? end - state.period + 1 : new Date(info.generated + 28800000).getUTCFullYear();
  if (!daily) for (const row of scope) start = Math.min(start, new Date(row[1] + 28800000).getUTCFullYear());
  const length = daily ? state.period : new Date(info.generated + 28800000).getUTCFullYear() - start + 1;
  chart = Array.from({ length }, (_, i) => [
    daily ? new Date((start + i) * DAY).toISOString().slice(5, 10).replace('-', '/') : String(start + i),
    0,
    0,
  ]);
  for (const row of scope) {
    const risk = level(row[5]);
    counts[risk]++;
    const bin = chart[(daily ? day(row[1]) : new Date(row[1] + 28800000).getUTCFullYear()) - start];
    if (bin) {
      bin[1]++;
      if (risk < 2) bin[2]++;
    }
  }
  renderSummary();
}
function renderSummary() {
  $('#total').textContent = fmt(scope.length);
  const sum = scope.length || 1;
  let offset = 0;
  $('#arcs').innerHTML = scope.length
    ? counts
        .map((n, i) => {
          const ratio = (n / sum) * 100;
          const gap = ratio === 100 ? 0 : Math.min(0.62, ratio / 4);
          const shape = n
            ? '<circle cx="90" cy="90" r="74" pathLength="100" fill="none" stroke="var(--' +
              colors[i] +
              ')" stroke-width="26" stroke-dasharray="' +
              (ratio - gap) +
              ' 100" transform="rotate(' +
              (offset * 3.6 - 90) +
              ' 90 90)"/>'
            : '';
          offset += ratio;
          return shape;
        })
        .join('')
    : '<circle cx="90" cy="90" r="74" stroke="var(--border)" fill="none" stroke-width="26"/>';
  $('#risk-list').innerHTML = counts
    .map(
      (n, i) =>
        '<button data-risk="' +
        i +
        '" aria-pressed="' +
        (state.severity === i) +
        '" title="' +
        ui.filter(ui.labels[i]) +
        '"><b style="background:var(--' +
        colors[i] +
        ')"></b><span>' +
        ui.labels[i] +
        '</span><strong>' +
        fmt(n) +
        '</strong><em>' +
        ((100 * n) / sum).toFixed(1) +
        '%</em></button>',
    )
    .join('');
  plot();
}
$('#risk-list').onclick = (e) => {
  const btn = e.target.closest('button');
  if (btn) {
    const i = +btn.dataset.risk;
    state.severity = state.severity === i ? -1 : i;
    state.page = 1;
    controls();
    refresh();
  }
};
function curve(points) {
  // 单调三次插值限制在相邻观测值之间。
  const slopes = points.map(([x, y], i) => {
    if (!i || !points[i + 1]) return 0;
    const a = y - points[i - 1][1],
      b = points[i + 1][1] - y;
    return a * b > 0 ? (2 * a * b) / (a + b) : 0;
  });
  return points
    .map(([x, y], i) => {
      if (i === 0) return 'M' + x + ' ' + y;
      const [u, v] = points[i - 1],
        step = (x - u) / 3;
      return 'C' + [u + step, v + slopes[i - 1] / 3, x - step, y - slopes[i] / 3, x, y].join(' ');
    })
    .join('');
}
function plot() {
  const el = $('#plot');
  const w = el.clientWidth,
    h = el.clientHeight;
  if (!w || !chart.length) return;
  const max = Math.max(4, ...chart.map((p) => p[1]));
  const unit = Math.pow(10, Math.floor(Math.log10(max / 4)));
  const tick = Math.ceil(max / (unit * 4)) * unit;
  const left = (w < 420 ? 7 : 8) * fmt(tick * 4).length + 9,
    right = w - (w < 420 ? 15 : 19),
    bottom = h - 29;
  const spacing = (right - left) / Math.max(1, chart.length - 1);
  const x = (i) => (chart.length === 1 ? (left + right) / 2 : left + spacing * i);
  const y = (n) => bottom - ((bottom - 10) * n) / (tick * 4);
  let svg =
    '<svg width="100%" height="100%" aria-hidden="true"><defs><linearGradient id="tint" x1="0" x2="0" y1="0" y2="1"><stop stop-color="var(--line)" stop-opacity=".21"/><stop offset="1" stop-color="var(--line)" stop-opacity=".015"/></linearGradient></defs>';
  for (let i = 0; i < 5; i++) {
    const row = y(i * tick);
    svg +=
      '<path d="M' +
      left +
      ' ' +
      row +
      'H' +
      right +
      '" stroke="var(--grid)" stroke-dasharray="4 4"/><text x="' +
      (left - 11) +
      '" y="' +
      (row + 4) +
      '" text-anchor="end">' +
      fmt(i * tick) +
      '</text>';
  }
  const stride = Math.ceil(chart.length / (w < 420 ? 7 : 12));
  chart.forEach(([label], i) => {
    if ((chart.length - 1 - i) % stride === 0)
      svg += '<text x="' + x(i) + '" y="' + (h - 5) + '" text-anchor="middle">' + label + '</text>';
  });
  for (const j of [1, 2]) {
    const points = chart.map((row, i) => [x(i), y(row[j])]);
    const d = curve(points),
      color = j === 1 ? 'var(--line)' : 'var(--hot)';
    if (j === 1) svg += '<path d="' + d + 'L' + right + ' ' + bottom + 'H' + left + 'Z" fill="url(#tint)"/>';
    svg +=
      '<path d="' +
      d +
      '" stroke="' +
      color +
      '" stroke-width="' +
      (j === 1 ? 2.7 : 2.2) +
      '" fill="none" stroke-linecap="round"/>';
    if (chart.length <= 14)
      for (const [px, py] of points) {
        svg +=
          '<circle cx="' +
          px +
          '" cy="' +
          py +
          '" r="' +
          (j === 1 ? 3.7 : 3.1) +
          '" stroke="' +
          color +
          '" stroke-width="2" fill="var(--paper)"/>';
      }
  }
  el.innerHTML =
    svg +
    '</svg>' +
    chart
      .map(([label, all, high], i) => {
        const width = Math.min(spacing, 80),
          pos = Math.max(0, Math.min(w - width, x(i) - width / 2));
        return (
          '<button style="left:' +
          pos +
          'px;width:' +
          width +
          'px" aria-label="' +
          label +
          ' ' +
          ui.all +
          ' ' +
          all +
          ' ' +
          ui.high +
          ' ' +
          high +
          '"><span style="left:' +
          (x(i) - pos) +
          'px"></span><b class="tooltip" style="left:' +
          Math.min(w - pos - 159, Math.max(-pos, x(i) - pos - 70)) +
          'px">' +
          label +
          '<br>' +
          ui.all +
          '　' +
          fmt(all) +
          '<br>' +
          ui.high +
          '　' +
          fmt(high) +
          '</b></button>'
        );
      })
      .join('');
}
new ResizeObserver(plot).observe($('#plot'));

function searchText(row) {
  // 检索范围与界面语言无关，切换语言时无需重新过滤历史索引。
  return [row[0], row[2], row[3], row[4], row[8], title(row, languages['zh-CN']), title(row, languages.en)]
    .join(' ')
    .toLowerCase();
}
function toIndex(data) {
  const tags = Object.values(data.refs);
  const fix = tags.some((t) => t === 'patch' || t === 'nvd-patch')
    ? 1
    : data.solutions.length || data.excerpt
      ? 2
      : data.workarounds.length || tags.includes('mitigation') || data.kev
        ? 3
        : tags.some((t) => t === 'vendor-advisory' || t === 'release-notes')
          ? 4
          : 0;
  return [
    data.id,
    data.published,
    data.product,
    data.vendor,
    data.cwe,
    data.rating?.[0] ?? null,
    fix,
    Number(!!data.kev),
    data.title || data.problem,
  ];
}
const compare = {
  recent: (a, b) => day(b[1]) - day(a[1]) || Number(!a[5]) - Number(!b[5]) || b[1] - a[1],
  date: (a, b) => b[1] - a[1],
  early: (a, b) => a[1] - b[1],
  score: (a, b) => (b[5] ?? -1) - (a[5] ?? -1) || b[1] - a[1],
  lowest: (a, b) => (a[5] ?? 99) - (b[5] ?? 99) || b[1] - a[1],
};
let summaryKey;
async function refresh() {
  if (!info) return;
  const rev = ++revision;
  const query = $('#query').value.trim().toLowerCase();
  const code = query.toUpperCase();
  const exact = CVE.test(code);
  const key = savedPage ? 'saved' + favorites.size : 'period' + state.period;
  const filterActive = state.kev || state.severity !== -1 || state.remedy !== -1 || query;
  $('#reset').hidden = !filterActive;
  $('#export').disabled = true;
  const notice = $('#scope');
  notice.hidden = true;
  try {
    let list;
    if (savedPage) list = [...favorites.values()];
    else if (!state.period) {
      if (!archive) {
        notice.hidden = false;
        message(notice, 'loadingHistory');
        $('#rows').innerHTML = '';
        $('.paginator').hidden = true;
      }
      list = await historyRows();
    } else list = latest.filter((row) => day(info.generated) - day(row[1]) < state.period);
    if (rev !== revision) return;
    if (key !== summaryKey) {
      scope = list;
      summaryKey = key;
      summary();
    }
    $$('#risk-list button').forEach((el, i) => el.setAttribute('aria-pressed', state.severity === i));
    let outOfRange = false;
    if (exact && !savedPage && state.period && !list.some((row) => row[0] === code)) {
      let row = latest.find((r) => r[0] === code);
      if (!row) {
        const data = await details(code).catch(() => null);
        if (rev !== revision) return;
        if (data) row = toIndex(data);
      }
      list = row ? [row] : [];
      outOfRange = !!row;
    }
    const words = query.split(/\s+/);
    const matches = (row) => {
      if (!query) return true;
      if (exact) return row[0] === code;
      const text = searchText(row);
      return words.every((term) => text.includes(term));
    };
    results = list
      .filter(
        (row) =>
          (state.severity === -1 || level(row[5]) === state.severity) &&
          (state.remedy === -1 || row[6] === state.remedy) &&
          (!state.kev || row[7]) &&
          matches(row),
      )
      .sort(compare[state.order]);
    notice.hidden = !outOfRange;
    if (outOfRange) message(notice, 'outsidePeriod');
    render();
  } catch (e) {
    if (rev !== revision) return;
    notice.hidden = false;
    message(notice, 'historyError');
    console.error(e);
  }
}
const pageSize = 20;
let exporting = false;
function render() {
  const count = results.length,
    pages = Math.max(1, Math.ceil(count / pageSize));
  const page = (state.page = Math.min(pages, state.page));
  const start = (page - 1) * pageSize;
  $('#rows').innerHTML = results
    .slice(start, start + pageSize)
    .map((row) => {
      const [id, ms, product, vendor, cwe, score, code, kev, raw] = row;
      const name = title(row);
      const sub = raw !== name && raw ? raw : [vendor, product, cwe].filter(Boolean).join(' · ');
      return (
        '<tr data-id="' +
        id +
        '"><td><div class="cve"><a href="#' +
        id +
        '">' +
        id +
        '</a><button class="copy icon-btn" data-copy="' +
        id +
        '" title="' +
        ui.copyId +
        '" aria-label="' +
        ui.copy +
        ' ' +
        id +
        '">' +
        icon('copy') +
        '</button></div></td>' +
        '<td><div class="name"><a href="#' +
        id +
        '">' +
        esc(name) +
        '</a>' +
        (kev ? '<span class="hot" title="' + ui.exploited + '">' + icon('flame') + '</span>' : '') +
        '</div><span class="subline" title="' +
        esc(sub) +
        '">' +
        esc(sub) +
        '</span></td>' +
        '<td>' +
        badge(score) +
        '</td><td>' +
        remedy(code) +
        '</td><td><time datetime="' +
        new Date(ms).toISOString() +
        '">' +
        dateTime(ms) +
        '</time></td><td>' +
        bookmark(id) +
        '</td></tr>'
      );
    })
    .join('');
  $('#empty').hidden = !!count;
  const empty =
    savedPage && !favorites.size
      ? 'noBookmarks'
      : !savedPage && state.period
        ? 'noRecentMatches'
        : 'noMatches';
  message($('#empty'), empty);
  $('#export').disabled = exporting || !count;
  $('.paginator').hidden = !count;
  $('#result').textContent = ui.results(fmt(count), fmt(start + 1), fmt(Math.min(start + pageSize, count)));
  const pageButton = (n, inner, label) =>
    '<button data-page="' +
    n +
    '" aria-label="' +
    label +
    '" ' +
    (n === page ? 'aria-current="page"' : '') +
    (n < 1 || n > pages ? ' disabled' : '') +
    '>' +
    inner +
    '</button>';
  let buttons = pageButton(page - 1, icon('prev'), ui.prev),
    prev = 0;
  const first = Math.max(1, Math.min(page - 1, pages - 2));
  for (const n of new Set([1, first, first + 1, first + 2, pages])) {
    if (n > pages) continue;
    if (prev + 1 < n) buttons += '<span>…</span>';
    buttons += pageButton(n, fmt(n), ui.page(n));
    prev = n;
  }
  $('#pages').innerHTML = buttons + pageButton(page + 1, icon('next'), ui.next);
}
$('#pages').onclick = (e) => {
  const btn = e.target.closest('button');
  if (btn) {
    state.page = Number(btn.dataset.page);
    render();
    $('.records').scrollIntoView({ block: 'start' });
  }
};
$('#rows').onclick = (e) => {
  const row = e.target.closest('tr');
  if (row && !e.target.closest('button,a') && !getSelection().toString()) location.hash = row.dataset.id;
};

let toastTimer;
function notify(msg) {
  const box = $('#toast');
  ($('#dialog').open ? $('#dialog') : document.body).append(box);
  box.hidden = false;
  box.textContent = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (box.hidden = true), 2200);
}
async function copy(value) {
  try {
    await navigator.clipboard.writeText(value);
    notify(ui.copied);
  } catch {
    const input = document.createElement('textarea');
    ($('#dialog').open ? $('#dialog') : document.body).append(input);
    input.value = value;
    input.select();
    const copied = document.execCommand('copy');
    input.remove();
    if (copied) notify(ui.copied);
    else prompt(ui.copyPrompt, value);
  }
}
let opened;
document.addEventListener('click', (e) => {
  const btn = e.target.closest('button');
  if (!btn) return;
  if (btn.dataset.copy) copy(btn.dataset.copy);
  if (!btn.dataset.save) return;
  const id = btn.dataset.save,
    exists = favorites.has(id);
  if (exists) favorites.delete(id);
  else favorites.set(id, opened?.id === id ? toIndex(opened) : results.find((r) => r[0] === id));
  const ok = save('bookmarks', [...favorites]);
  $$('[data-save="' + id + '"]').forEach((el) => {
    el.outerHTML = bookmark(id);
  });
  if (savedPage) refresh();
  notify(!ok ? ui.storageError : exists ? ui.removed : ui.added);
});

const modal = $('#dialog');
let redrawDialog;
function panel(name, html, redraw) {
  redrawDialog = redraw;
  $('#modal-heading').textContent = name;
  $('#body').innerHTML = html;
  if (!modal.open) {
    // 切换语言会重绘表格，关闭弹窗时将焦点还给同一条记录的链接。
    const link = document.activeElement.closest('#rows a');
    if (link) {
      const column = link.closest('.name') ? '.name' : '.cve';
      modal.addEventListener(
        'close',
        () => {
          if (
            !link.isConnected &&
            (document.activeElement === document.body || modal.contains(document.activeElement))
          ) {
            $(column + ' a[href="' + link.hash + '"]')?.focus({ preventScroll: true });
          }
        },
        { once: true },
      );
    }
    modal.showModal();
  }
  modal.scrollTop = 0;
}
function close() {
  if (CVE.test(location.hash.slice(1))) history.replaceState(null, '', savedPage ? '#saved' : '#overview');
  modal.close();
  opened = null;
}
modal.oncancel = (e) => {
  e.preventDefault();
  close();
};
$('#close').onclick = close;
modal.onclick = (e) => {
  const r = modal.getBoundingClientRect();
  if (
    e.target === modal &&
    (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom)
  )
    close();
};
function external(url, text) {
  if (!/^https?:\/\//i.test(url)) return '';
  return (
    '<a class="ref" target="_blank" rel="noopener noreferrer" href="' +
    esc(url) +
    '">' +
    esc(text) +
    icon('external') +
    '</a>'
  );
}
const original = (value, lang) =>
  '<div class="original" lang="' + esc(lang) + '" dir="auto">' + esc(value) + '</div>';
function bilingual(source, zh, issuer, url, lang = 'en') {
  const attribution = '<span class="source-text">' + esc(issuer) + '</span>' + external(url, ui.viewSource);
  if (ui.lang === 'en' || !zh || zh === source) {
    return '<div class="source-line">' + attribution + '</div>' + original(source, lang);
  }
  return (
    '<section class="bilingual"><div class="source-line"><span class="mt">' +
    ui.translated +
    '</span>' +
    attribution +
    '</div><div class="translation" lang="zh-Hans">' +
    esc(zh) +
    '</div>' +
    '<details' +
    (source.length < 700 ? ' open' : '') +
    '><summary>' +
    (/^en\b/i.test(lang) ? '英文原文' : '原文') +
    '</summary>' +
    original(source, lang) +
    '</details></section>'
  );
}
function displayDetail(d) {
  const row = toIndex(d),
    code = row[6];
  const zh = d.zh || {};
  const cveUrl = 'https://www.cve.org/CVERecord?id=' + d.id;
  const kevUrl = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + d.id;
  const parallel = (raw, translated, lang) => bilingual(raw, translated, d.issuer, cveUrl, lang);
  const refList = Object.entries(d.refs);
  const links = (patches) =>
    refList
      .filter(([, tag]) => (tag !== 'reference') === patches)
      .map(([url, tag]) => external(url, ui.refs[tag] + ' · ' + url.replace(/^https?:\/\//i, '')))
      .join('');
  const product = esc(d.product || d.vendor || ui.product);
  const name = title(row);
  const targets = d.targets
    .map(
      ([maker, name, versions]) =>
        '<li><strong>' +
        esc([maker, name].filter(Boolean).join(' · ') || ui.unspecified) +
        '</strong>　' +
        esc(versions.join(ui.lang === 'en' ? ', ' : '、') || ui.checkVersions) +
        '</li>',
    )
    .join('');
  panel(
    d.id,
    '<div class="detail-id">' +
      badge(row[5]) +
      remedy(code) +
      (d.kev ? '<span class="badge l0">' + ui.exploited + '</span>' : '') +
      bookmark(d.id) +
      '</div>' +
      '<h2>' +
      esc(name) +
      '</h2>' +
      (d.title && d.title !== name ? '<p>' + esc(d.title) + '</p>' : '') +
      '<small class="metadata"><span>' +
      ui.disclosed +
      ' ' +
      dateTime(d.published) +
      '</span><span>' +
      ui.updated +
      ' ' +
      dateTime(d.updated) +
      '</span><span>' +
      esc(d.cwe) +
      '</span>' +
      (d.rating ? '<span>CVSS ' + esc(d.rating[1]) + ' · ' + esc(d.rating[2]) + '</span>' : '') +
      '</small>' +
      '<h3>' +
      ui.details +
      '</h3>' +
      parallel(d.description || ui.noDescription, zh.description, d.description ? d.lang : ui.lang) +
      '<h3>' +
      ui.targets +
      '</h3>' +
      (targets ? '<ul>' + targets + '</ul>' : '<p>' + ui.noTargets + '</p>') +
      '<h3>' +
      ui.remediation +
      '</h3>' +
      d.solutions.map((v, i) => parallel(v, zh.solutions?.[i])).join('') +
      (d.excerpt ? '<small>' + ui.excerpt + '</small>' + parallel(d.excerpt, zh.excerpt, d.lang) : '') +
      (d.workarounds.length ? '<h3>' + ui.workarounds + '</h3>' : '') +
      d.workarounds.map((v, i) => parallel(v, zh.workarounds?.[i])).join('') +
      (d.kev
        ? '<h3>' +
          ui.required +
          '</h3><small>' +
          ui.listed +
          ' ' +
          esc(d.kev[0]) +
          '</small>' +
          bilingual(d.kev[1], zh.kev, 'CISA KEV', kevUrl)
        : '') +
      '<p class="note">' +
      ui.advice +
      ' · ' +
      product +
      '<br>' +
      ui.methods[code] +
      (code === 0 && ui.temporary[d.cwe] ? '<br>' + ui.precaution + ui.temporary[d.cwe] : '') +
      '</p>' +
      '<div class="refs">' +
      links(true) +
      '</div><h3>' +
      ui.references +
      '</h3>' +
      '<div class="refs">' +
      external(cveUrl, ui.official) +
      external(
        'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/' +
          d.id.split('-')[1] +
          '/' +
          d.id.split('-')[2].slice(0, -3) +
          'xxx/' +
          d.id +
          '.json',
        ui.json,
      ) +
      external('https://nvd.nist.gov/vuln/detail/' + d.id, ui.nvd) +
      (d.kev ? external(kevUrl, ui.kev) : '') +
      links(false) +
      '</div>' +
      '<div class="detail-actions"><button class="control" data-copy="' +
      d.id +
      '">' +
      icon('copy') +
      ui.copyId +
      '</button>' +
      '<button class="control" data-copy="' +
      esc(location.href) +
      '">' +
      icon('external') +
      ui.copyLink +
      '</button></div>',
    () => displayDetail(d),
  );
}
function detailStatus(id, failed) {
  const html = failed
    ? '<p>' + ui.unavailable + '</p>' + external('https://www.cve.org/CVERecord?id=' + id, ui.checkCve)
    : ui.loadingDetail;
  panel(id, html, () => detailStatus(id, failed));
}
async function openDetail(id) {
  detailStatus(id, false);
  try {
    const d = await details(id);
    if (location.hash !== '#' + id) return;
    if (!d) throw Error();
    opened = d;
    displayDetail(d);
  } catch {
    if (location.hash === '#' + id) detailStatus(id, true);
  }
}
function showScores() {
  panel(
    ui.scores,
    '<p>' +
      ui.scoreInfo +
      '</p><br>' +
      ['9.0–10.0', '7.0–8.9', '4.0–6.9', '0.1–3.9', ui.unrated]
        .map((v, i) => '<p><span class="badge l' + i + '">' + ui.labels[i] + '</span>' + v + '</p>')
        .join('') +
      '<p class="note">' +
      ui.scoreNote +
      '</p>',
    showScores,
  );
}
function showSources() {
  if (!info) return;
  panel(
    ui.sources,
    '<p>' +
      ui.sourceInfo +
      '</p>' +
      '<h3>CVE Program</h3><p>' +
      ui.program(fmt(info.total)) +
      '</p>' +
      '<small>' +
      ui.release +
      ' ' +
      esc(info.release) +
      ' · ' +
      ui.changes +
      ' ' +
      dateTime(Date.parse(info.logTime)) +
      '</small>' +
      external('https://github.com/CVEProject/cvelistV5', ui.repository) +
      '<h3>' +
      ui.translated +
      '</h3><p>' +
      ui.translationInfo +
      '</p>' +
      external('https://mozilla.github.io/translations/firefox-models/', ui.model) +
      '<h3>NIST NVD</h3><p>' +
      ui.nvdInfo(fmt(info.nvdCount)) +
      '</p>' +
      external('https://nvd.nist.gov/vuln/data-feeds', ui.feeds) +
      '<h3>CISA KEV</h3><p>' +
      ui.kevInfo(esc(info.kevVersion), fmt(info.kevCount)) +
      '</p>' +
      external('https://www.cisa.gov/known-exploited-vulnerabilities-catalog', ui.catalog) +
      '<p class="note">' +
      ui.sourceNote +
      '<br><a href="NOTICE.txt" target="_blank" rel="noopener">' +
      ui.notices +
      '</a></p>',
    showSources,
  );
}
function showRelatedSites() {
  panel(
    ui.relatedSites,
    '<div class="site-list">' +
      external('https://ojbkxiongdei.github.io/core40/#home', ui.fitnessSite) +
      external('https://ojbkxiongdei.github.io/safe-life/#top', ui.safetySite) +
      external('https://ojbkxiongdei.github.io/moyu-writer/', ui.writingSite) +
      external('https://ojbkxiongdei.github.io/cloudops-lab/', ui.cloudSite) +
      external('https://ojbkxiongdei.github.io/vulnscope/', ui.vulnerabilitySite) +
      '</div>',
    showRelatedSites,
  );
}
$('#score-help').onclick = showScores;
$('#sources').onclick = showSources;
$('#related-sites').onclick = showRelatedSites;
$('.skip').onclick = (event) => {
  event.preventDefault();
  $('#query').focus();
};
function navigate() {
  const id = location.hash.slice(1);
  if (CVE.test(id)) return openDetail(id);
  if (modal.open) {
    modal.close();
    opened = null;
    if (savedPage === (id === 'saved')) return;
  }
  savedPage = id === 'saved';
  for (const [selector, active] of [
    ['#saved', savedPage],
    ['#overview', !savedPage],
  ]) {
    if (active) $(selector).setAttribute('aria-current', 'page');
    else $(selector).removeAttribute('aria-current');
  }
  $('.summary').hidden = savedPage;
  pageTitle();
  $('#query').value = '';
  Object.assign(state, defaults);
  controls();
  refresh();
  if (id === 'query') $('#query').focus();
  else window.scrollTo(0, 0);
}
function csvCell(value) {
  const str = String(value ?? '');
  return '"' + (/^[\s]*[=+\-@＝＋－＠]/.test(str) ? "'" : '') + str.replaceAll('"', '""') + '"';
}
$('#export').onclick = async () => {
  const rows = results;
  const text = ui;
  const btn = $('#export');
  exporting = true;
  btn.disabled = true;
  const parts = ['\uFEFF' + text.csv + '\r\n'];
  for (let index = 0; index < rows.length; index += 5000) {
    parts.push(
      rows
        .slice(index, index + 5000)
        .map(
          (r) =>
            [
              r[0],
              title(r, text),
              r[8],
              r[2],
              r[3],
              r[4],
              text.labels[level(r[5])],
              r[5],
              text.fixes[r[6]],
              r[7] ? text.yes : text.no,
              dateTime(r[1]),
              'https://www.cve.org/CVERecord?id=' + r[0],
            ]
              .map(csvCell)
              .join(',') + '\r\n',
        )
        .join(''),
    );
    if (rows.length > 5000) await new Promise((resolve) => setTimeout(resolve, 0));
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob(parts, { type: 'text/csv;charset=utf-8' }));
  a.download = 'VulnScope-' + china(info.generated).slice(0, 10) + '.csv';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  exporting = false;
  btn.disabled = !results.length;
  notify(ui.exported(fmt(rows.length)));
};
function showTimestamp() {
  $('#updated').textContent = ui.lastUpdate + ' ' + dateTime(info.generated);
}
function updateTime() {
  const stale = Date.now() - info.generated > 3 * 3600000;
  delete $('#updated').dataset.i18n;
  showTimestamp();
  $('.sync').classList.toggle('stale', stale);
  message($('#status'), stale ? 'snapshot' : 'hourly');
  $('#warning').hidden = !stale;
  message($('#warning'), 'stale');
}
async function checkUpdate() {
  updateTime();
  if (location.protocol === 'file:') return;
  try {
    requests.delete('latest');
    const [next, rows] = await load('latest');
    if (next.generated <= info.generated) return;
    info = next;
    latest = rows;
    archive = undefined;
    summaryKey = undefined;
    requests.clear();
    for (const row of latest) if (favorites.has(row[0])) favorites.set(row[0], row);
    updateTime();
    await refresh();
    if (opened) await openDetail(opened.id);
  } catch {
    $('#warning').hidden = false;
    message($('#warning'), 'updateError');
  }
}
async function init() {
  try {
    [info, latest] = await load('latest');
    updateTime();
    setInterval(checkUpdate, 3600000);
    for (const row of latest) if (favorites.has(row[0])) favorites.set(row[0], row);
    if (CVE.test(location.hash.slice(1))) {
      controls();
      refresh();
    }
    navigate();
    window.addEventListener('hashchange', navigate);
  } catch (e) {
    console.error(e);
    message($('#updated'), 'unavailableData');
    message($('#empty'), 'DecompressionStream' in window ? 'missingData' : 'unsupported');
  }
}
localize();
init();
