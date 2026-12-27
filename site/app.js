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
function theme(dark) {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  $('#theme').innerHTML = icon(dark ? 'sun' : 'moon');
  $('#theme').ariaLabel = $('#theme').title = dark ? '切换到浅色模式' : '切换到深色模式';
}
theme(read('dark', false));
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
const labels = ['严重', '高危', '中危', '低危', '未评级'];
const colors = ['critical', 'high', 'medium', 'low', 'unknown'];
const fixes = ['待确认', '已有补丁', '修复建议', '缓解措施', '厂商公告'];
const level = (score) =>
  score == null || score === 0 ? 4 : score >= 9 ? 0 : score >= 7 ? 1 : score >= 4 ? 2 : 3;
const cweNames = {
  20: '输入验证不当',
  22: '路径遍历',
  23: '相对路径遍历',
  36: '绝对路径遍历',
  59: '链接解析不当',
  73: '外部控制文件路径',
  77: '命令注入',
  78: '操作系统命令注入',
  79: '跨站脚本 (XSS)',
  80: '跨站脚本 (XSS)',
  88: '参数注入',
  89: 'SQL 注入',
  90: 'LDAP 注入',
  91: 'XML 注入',
  93: '换行符注入',
  94: '代码注入',
  95: '动态代码注入',
  98: '文件包含',
  113: 'HTTP 响应拆分',
  116: '输出编码不当',
  119: '内存边界操作不当',
  120: '缓冲区溢出',
  121: '栈缓冲区溢出',
  122: '堆缓冲区溢出',
  125: '越界读取',
  129: '数组索引验证不当',
  134: '格式字符串',
  184: '黑名单不完整',
  190: '整数溢出',
  191: '整数下溢',
  200: '信息泄露',
  201: '敏感信息外泄',
  203: '可观察差异导致信息泄露',
  204: '响应差异导致信息泄露',
  209: '错误信息泄露',
  212: '敏感信息清理不当',
  248: '未捕获异常',
  250: '过高权限执行',
  266: '权限分配不当',
  269: '权限管理不当',
  276: '默认权限配置不当',
  284: '访问控制不当',
  285: '授权不当',
  287: '身份验证不当',
  288: '身份验证绕过',
  290: '身份伪造',
  295: '证书验证不当',
  306: '关键功能缺少身份验证',
  307: '认证尝试次数限制不当',
  311: '敏感数据未加密',
  312: '明文存储敏感数据',
  319: '明文传输敏感数据',
  321: '硬编码密钥',
  330: '随机性不足',
  340: '标识符可预测',
  345: '数据真实性验证不足',
  346: '来源验证错误',
  347: '签名验证不当',
  352: '跨站请求伪造 (CSRF)',
  362: '竞态条件',
  367: '检查与使用时间不一致',
  369: '除零错误',
  379: '临时文件权限不当',
  400: '资源消耗失控',
  401: '内存泄漏',
  407: '算法复杂度异常',
  409: '数据放大',
  415: '重复释放内存',
  416: '释放后使用',
  426: '搜索路径不可信',
  427: '搜索路径控制不当',
  434: '危险文件上传',
  436: '解析不一致',
  444: 'HTTP 请求走私',
  476: '空指针解引用',
  502: '不安全反序列化',
  522: '凭据保护不足',
  532: '日志记录敏感信息',
  601: '开放重定向',
  611: 'XML 外部实体注入',
  613: '会话过期机制不当',
  624: '可执行正则表达式错误',
  639: '用户可控标识导致越权',
  640: '密码找回机制不当',
  674: '递归深度失控',
  680: '整数溢出导致缓冲区溢出',
  693: '保护机制失效',
  732: '权限配置不当',
  770: '资源分配无限制',
  772: '资源未释放',
  787: '越界写入',
  789: '内存分配失控',
  798: '硬编码凭据',
  807: '不可信输入用于安全决策',
  829: '引入不可信功能',
  835: '无限循环',
  862: '缺少授权检查',
  863: '授权验证不当',
  908: '使用未初始化资源',
  915: '对象属性修改不当',
  918: '服务端请求伪造 (SSRF)',
  943: '数据查询注入',
  1188: '默认配置不安全',
  1284: '数量验证不当',
  1321: '原型污染',
  1333: '正则表达式拒绝服务',
  1336: '模板注入',
  1392: '默认凭据',
};
function title(row) {
  const product = row[2] || row[3];
  const type = cweNames[row[4].slice(4)];
  if (product && type) return product + ' ' + type + '漏洞';
  return row[8] || (product || row[0]) + ' ' + (type || '安全') + '漏洞';
}
function badge(score) {
  const i = level(score);
  return (
    '<span class="badge l' +
    i +
    '">' +
    labels[i] +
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
    fixes[code] +
    '</span>'
  );
}
function bookmark(id) {
  const marked = favorites.has(id);
  const label = (marked ? '取消收藏 ' : '收藏 ') + id;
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
const choices = {
  period: [
    'calendar',
    '披露时间范围',
    [
      [7, '近 7 天'],
      [14, '近 14 天'],
      [30, '近 30 天'],
      [0, '全部时间'],
    ],
  ],
  severity: ['shield', '风险等级', [[-1, '风险等级'], ...labels.map((v, i) => [i, v])]],
  remedy: ['wrench', '修复状态', [[-1, '修复状态'], ...fixes.map((v, i) => [i, v])]],
  order: [
    'order',
    '排序方式',
    [
      ['recent', '综合排序'],
      ['date', '最新披露'],
      ['early', '最早披露'],
      ['score', '风险从高到低'],
      ['lowest', '风险从低到高'],
    ],
  ],
};
function collapse() {
  $$('.menu').forEach((el) => {
    el.hidden = true;
    el.previousElementSibling.setAttribute('aria-expanded', 'false');
  });
}
function controls() {
  for (const [key, [glyph, label, opts]] of Object.entries(choices)) {
    const chosen = opts.find(([v]) => v === state[key])[1];
    const active = ['severity', 'remedy'].includes(key) && state[key] !== -1;
    const hint =
      key === 'order' && state.order === 'recent' ? '按披露日期倒序，同一天优先显示已有评分的漏洞' : label;
    const div = $('#' + key);
    div.innerHTML =
      '<button class="control' +
      (active ? ' selected' : '') +
      '" aria-label="' +
      label +
      '，' +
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
            (v === -1 ? '全部' + label : name) +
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
  const counts = labels.map(() => 0);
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
        '" title="筛选' +
        labels[i] +
        '漏洞"><b style="background:var(--' +
        colors[i] +
        ')"></b><span>' +
        labels[i] +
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
          ' 全部漏洞 ' +
          all +
          ' 高危及以上 ' +
          high +
          '"><span style="left:' +
          (x(i) - pos) +
          'px"></span><b class="tooltip" style="left:' +
          Math.min(w - pos - 159, Math.max(-pos, x(i) - pos - 70)) +
          'px">' +
          label +
          '<br>全部漏洞　' +
          fmt(all) +
          '<br>高危及以上　' +
          fmt(high) +
          '</b></button>'
        );
      })
      .join('');
}
new ResizeObserver(plot).observe($('#plot'));

function searchText(row) {
  return [row[0], row[2], row[3], row[4], row[8], title(row)].join(' ').toLowerCase();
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
        notice.textContent = '正在读取完整历史索引…';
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
    results = list
      .filter(
        (row) =>
          (state.severity === -1 || level(row[5]) === state.severity) &&
          (state.remedy === -1 || row[6] === state.remedy) &&
          (!state.kev || row[7]) &&
          (!query || (exact ? row[0] === code : words.every((term) => searchText(row).includes(term)))),
      )
      .sort(compare[state.order]);
    notice.hidden = !outOfRange;
    if (outOfRange) notice.textContent = '已匹配当前时间范围之外的历史编号，图表仍显示所选时段。';
    render();
  } catch (e) {
    if (rev !== revision) return;
    notice.hidden = false;
    notice.textContent = '历史索引读取失败，请重试或切换到近 30 天。';
    console.error(e);
  }
}
const pageSize = 20;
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
        '" title="复制编号" aria-label="复制 ' +
        id +
        '">' +
        icon('copy') +
        '</button></div></td>' +
        '<td><div class="name"><a href="#' +
        id +
        '">' +
        esc(name) +
        '</a>' +
        (kev ? '<span class="hot" title="已被利用">' + icon('flame') + '</span>' : '') +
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
  $('#empty').textContent =
    savedPage && !favorites.size
      ? '暂无收藏。点击漏洞右侧的书签即可收藏。'
      : '没有匹配的漏洞，请调整关键词或筛选条件。' +
        (!savedPage && state.period ? '旧记录可选择「全部时间」查询。' : '');
  $('#export').disabled = !count;
  $('.paginator').hidden = !count;
  $('#result').textContent =
    '共 ' + fmt(count) + ' 条，显示 ' + fmt(start + 1) + '–' + fmt(Math.min(start + pageSize, count)) + ' 条';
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
  let buttons = pageButton(page - 1, icon('prev'), '上一页'),
    prev = 0;
  const first = Math.max(1, Math.min(page - 1, pages - 2));
  for (const n of new Set([1, first, first + 1, first + 2, pages])) {
    if (n > pages) continue;
    if (prev + 1 < n) buttons += '<span>…</span>';
    buttons += pageButton(n, fmt(n), '第 ' + n + ' 页');
    prev = n;
  }
  $('#pages').innerHTML = buttons + pageButton(page + 1, icon('next'), '下一页');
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
    notify('已复制');
  } catch {
    const input = document.createElement('textarea');
    ($('#dialog').open ? $('#dialog') : document.body).append(input);
    input.value = value;
    input.select();
    const copied = document.execCommand('copy');
    input.remove();
    if (copied) notify('已复制');
    else prompt('请复制以下内容', value);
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
  notify(!ok ? '浏览器存储受限，收藏仅在本次浏览中有效' : exists ? '已取消收藏' : '已加入我的收藏');
});

const modal = $('#dialog');
function panel(name, html) {
  $('#modal-heading').textContent = name;
  $('#body').innerHTML = html;
  if (!modal.open) modal.showModal();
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
const original = (value) => '<div class="original" dir="auto">' + esc(value) + '</div>';
function bilingual(source, zh, issuer, url) {
  const attribution = '<span class="source-text">' + esc(issuer) + '</span>' + external(url, '查看来源');
  if (!zh || zh === source) {
    return '<div class="source-line">' + attribution + '</div>' + original(source);
  }
  return (
    '<section class="bilingual"><div class="source-line"><span class="mt">中文机译</span>' +
    attribution +
    '</div><div class="translation" lang="zh-Hans">' + esc(zh) + '</div>' +
    '<details' + (source.length < 700 ? ' open' : '') + '><summary>英文原文</summary>' +
    '<div class="original" lang="en" dir="auto">' + esc(source) + '</div></details></section>'
  );
}
function displayDetail(d) {
  const row = toIndex(d),
    code = row[6];
  const zh = d.zh || {};
  const cveUrl = 'https://www.cve.org/CVERecord?id=' + d.id;
  const kevUrl = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + d.id;
  const parallel = (raw, translated) => bilingual(raw, translated, d.issuer, cveUrl);
  const refs = {
    patch: '补丁',
    'nvd-patch': 'NVD 补丁',
    'vendor-advisory': '厂商公告',
    'release-notes': '版本说明',
    mitigation: '缓解措施',
    reference: '相关资料',
  };
  const refList = Object.entries(d.refs);
  const links = (patches) =>
    refList
      .filter(([, tag]) => (tag !== 'reference') === patches)
      .map(([url, tag]) => external(url, refs[tag] + ' · ' + url.replace(/^https?:\/\//i, '')))
      .join('');
  const product = esc(d.product || d.vendor || '相关产品');
  const temporary = {
    'CWE-287': '限制账户管理和找回入口的访问范围，启用多因素认证并检查异常登录和账户变更记录。',
    'CWE-79': '检查受影响页面的输出编码，必要时临时关闭相关输入功能，并用内容安全策略限制脚本来源。',
    'CWE-89': '检查相关查询是否使用参数绑定，并限制应用所用数据库账户的权限。',
    'CWE-22': '限制相关文件接口的访问范围，将可读取目录和服务进程权限缩至必要范围。',
    'CWE-918': '限制服务的出站访问，只允许业务必需的目标地址。',
    'CWE-862': '暂时限制受影响功能的访问对象，并检查敏感操作的权限与审计记录。',
    'CWE-863': '核对服务端角色与资源授权规则，必要时停用受影响的功能。',
  };
  const methods = [
    '公告未明确标注补丁或解决方案。请核对受影响版本，限制对相关功能的访问，并跟进厂商安全更新。',
    '请先核对受影响的版本和分支，在测试环境验证下方补丁或包含该补丁的正式版本，更新后复核版本号。',
    '请对照公告原文核实修复要求，完成更新后验证受影响功能。',
    '优先执行公告中的缓解措施，持续关注厂商是否发布正式修复。',
    '请在下方厂商公告或版本说明中核对修复版本，再安排更新。',
  ];
  const targets = d.targets
    .map(
      ([maker, name, versions]) =>
        '<li><strong>' +
        esc([maker, name].filter(Boolean).join(' · ') || '未标明产品') +
        '</strong>　' +
        esc(versions.join('、') || '版本范围见原始记录') +
        '</li>',
    )
    .join('');
  panel(
    d.id,
    '<div class="detail-id">' +
      badge(row[5]) +
      remedy(code) +
      (d.kev ? '<span class="badge l0">已被利用</span>' : '') +
      bookmark(d.id) +
      '</div>' +
      '<h2>' +
      esc(title(row)) +
      '</h2><p>' +
      esc(d.title) +
      '</p>' +
      '<small class="metadata"><span>披露 ' +
      dateTime(d.published) +
      '</span><span>更新 ' +
      dateTime(d.updated) +
      '</span><span>' +
      esc(d.cwe) +
      '</span>' +
      (d.rating ? '<span>CVSS ' + esc(d.rating[1]) + ' · ' + esc(d.rating[2]) + '</span>' : '') +
      '</small>' +
      '<h3>漏洞描述</h3>' +
      parallel(d.description || '该记录未提供描述。', zh.description) +
      '<h3>受影响产品与版本</h3>' +
      (targets ? '<ul>' + targets + '</ul>' : '<p>未提供结构化版本，请核对公告原文。</p>') +
      '<h3>修复与缓解</h3>' +
      d.solutions.map((v, i) => parallel(v, zh.solutions?.[i])).join('') +
      (d.excerpt
        ? '<small>以下内容摘自漏洞描述，请结合上下文核对。</small>' + parallel(d.excerpt, zh.excerpt)
        : '') +
      (d.workarounds.length ? '<h3>临时措施</h3>' : '') +
      d.workarounds.map((v, i) => parallel(v, zh.workarounds?.[i])).join('') +
      (d.kev
        ? '<h3>CISA 处置要求</h3><small>列入 KEV 目录于 ' + esc(d.kev[0]) + '</small>' +
          bilingual(d.kev[1], zh.kev, 'CISA KEV', kevUrl)
        : '') +
      '<p class="note">本站建议 · ' +
      product +
      '<br>' +
      methods[code] +
      (code === 0 && temporary[d.cwe] ? '<br>临时防护可考虑以下措施。' + temporary[d.cwe] : '') +
      '</p>' +
      '<div class="refs">' +
      links(true) +
      '</div><h3>原文与参考链接</h3>' +
      '<div class="refs">' +
      external(cveUrl, 'CVE 官方记录') +
      external(
        'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/' +
          d.id.split('-')[1] +
          '/' +
          d.id.split('-')[2].slice(0, -3) +
          'xxx/' +
          d.id +
          '.json',
        '查看原始 JSON',
      ) +
      external('https://nvd.nist.gov/vuln/detail/' + d.id, 'NVD 记录') +
      (d.kev ? external(kevUrl, 'CISA KEV 目录') : '') +
      links(false) +
      '</div>' +
      '<div class="detail-actions"><button class="control" data-copy="' +
      d.id +
      '">' +
      icon('copy') +
      '复制编号</button>' +
      '<button class="control" data-copy="' +
      esc(location.href) +
      '">' +
      icon('external') +
      '复制详情链接</button></div>',
  );
}
async function openDetail(id) {
  panel(id, '正在读取原始记录…');
  try {
    const d = await details(id);
    if (location.hash !== '#' + id) return;
    if (!d) throw Error();
    opened = d;
    displayDetail(d);
  } catch {
    if (location.hash === '#' + id)
      panel(
        id,
        '<p>本地记录不可用，可能已被撤回或尚未同步。</p>' +
          external('https://www.cve.org/CVERecord?id=' + id, '核对 CVE 官方记录'),
      );
  }
}
$('#score-help').onclick = () =>
  panel(
    '风险评级说明',
    '<p>采用 CVE 中的 CVSS 基础分，依次优先使用 4.0、3.1、3.0。同版本优先采用披露机构的评分，缺失时尝试由 NVD 近期数据补充。</p><br>' +
      ['9.0–10.0', '7.0–8.9', '4.0–6.9', '0.1–3.9', '无有效评分或 0.0']
        .map((v, i) => '<p><span class="badge l' + i + '">' + labels[i] + '</span>' + v + '</p>')
        .join('') +
      '<p class="note">图表按所选时间范围统计。点击图例可筛选列表。综合排序按披露日期倒序排列，同一天优先显示已有评分的记录。</p>',
  );
$('#sources').onclick = () => {
  if (!info) return;
  panel(
    '数据来源',
    '<p>本站按 CVE 编号汇总已公开的漏洞，每小时计划同步一次。各机构发布和评分可能有延迟，未公开或未分配 CVE 的问题不在收录范围内。</p>' +
      '<h3>CVE Program</h3><p>共 ' +
      fmt(info.total) +
      ' 条公开记录。使用每日全量包、小时增量与变更日志，移除已撤回项。中文标题由产品与 CWE 类型整理，详情保留原始描述及修复字段。</p>' +
      '<small>版本 ' +
      esc(info.release) +
      ' · 变更日志 ' +
      dateTime(Date.parse(info.logTime)) +
      '</small>' +
      external('https://github.com/CVEProject/cvelistV5', 'CVE List 官方数据仓库') +
      '<h3>中文机译</h3><p>每次同步时使用 Firefox Translations 的简体中文模型离线翻译漏洞描述、修复建议和缓解措施。点击“英文原文”可展开对照。版本号、适用条件和操作步骤请以来源公告为准。</p>' +
      external('https://mozilla.github.io/translations/firefox-models/', 'Mozilla 翻译模型') +
      '<h3>NIST NVD</h3><p>使用近期发布与变更记录补充评分和补丁链接，本次比对 ' +
      fmt(info.nvdCount) +
      ' 个编号。</p>' +
      external('https://nvd.nist.gov/vuln/data-feeds', 'NVD 数据源') +
      '<h3>CISA KEV</h3><p>用于标注已知被利用漏洞和处置要求。目录版本 ' +
      esc(info.kevVersion) +
      '，共 ' +
      fmt(info.kevCount) +
      ' 项。</p>' +
      external('https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'CISA 已知被利用漏洞目录') +
      '<p class="note">修复状态依据来源字段和链接标签整理。“已有补丁”仅表示来源标注了补丁链接。请以厂商公告和适用版本为准。收藏保存在当前浏览器。<br><a href="NOTICE.txt" target="_blank" rel="noopener">查看许可与声明</a></p>',
  );
};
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
  $('#page-title').textContent = savedPage ? '我的收藏' : '漏洞情报';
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
  const btn = $('#export');
  btn.disabled = true;
  const parts = [
    '\uFEFF漏洞编号,漏洞名称,原始标题,产品,厂商,CWE,风险等级,CVSS,修复状态,已知被利用,披露时间(北京时间),官方原文\r\n',
  ];
  for (let index = 0; index < rows.length; index += 5000) {
    parts.push(
      rows
        .slice(index, index + 5000)
        .map(
          (r) =>
            [
              r[0],
              title(r),
              r[8],
              r[2],
              r[3],
              r[4],
              labels[level(r[5])],
              r[5],
              fixes[r[6]],
              r[7] ? '是' : '否',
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
  btn.disabled = !results.length;
  notify('已导出 ' + fmt(rows.length) + ' 条记录');
};
function updateTime() {
  const stale = Date.now() - info.generated > 3 * 3600000;
  $('#updated').textContent = '更新于 ' + dateTime(info.generated);
  $('.sync').classList.toggle('stale', stale);
  $('#status').textContent = stale ? '历史快照' : '每小时更新';
  $('#warning').hidden = !stale;
  $('#warning').textContent = '数据已超过 3 小时未刷新，请核对上次更新时间及原始公告。';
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
    $('#warning').textContent = '检查站点更新失败，正在显示上次读取的快照。';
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
    $('#updated').textContent = '数据不可用';
    $('#empty').textContent =
      'DecompressionStream' in window
        ? '没有读到静态数据包。请检查 site/data 是否完整。'
        : '请使用支持 gzip 解压的现代浏览器打开。';
  }
}
init();
