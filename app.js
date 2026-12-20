// BQ panel: static page. SA key → RS256 JWT (WebCrypto) → BigQuery REST (CORS). No server.
// 変更時の注意: コマンドを追加したら dispatch() と HELP の両方を更新する。

import { b64u, importSigningKey, parseKey, toCompact } from './key.js';

const $ = (id) => document.getElementById(id);
const STORE = 'bqp';
const SCOPE = 'https://www.googleapis.com/auth/cloud-platform';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const ALIAS = Object.freeze({
  dt: 'bigquerydatatransfer', rs: 'bigqueryreservation', cn: 'bigqueryconnection',
  dp: 'bigquerydatapolicy', ah: 'analyticshub', crm: 'cloudresourcemanager',
});
const DISPOSITIONS = Object.freeze(['WRITE_APPEND', 'WRITE_TRUNCATE', 'WRITE_EMPTY']);
const LOAD_FORMATS = Object.freeze({
  csv: 'CSV', tsv: 'CSV', json: 'NEWLINE_DELIMITED_JSON', jsonl: 'NEWLINE_DELIMITED_JSON',
  ndjson: 'NEWLINE_DELIMITED_JSON', parquet: 'PARQUET', avro: 'AVRO', orc: 'ORC',
});

const helpText = (k) => `URL実行: #k=${k}&q=<urlencoded cmd>[&p=&loc=&max=&fmt=&gb=]  結果=#out 状態=#st(running|ok|err)
<SQL>                      クエリ/DML/DDL/スクリプト(標準SQL)
dry <SQL>                  dry run: bytes+schema
gb欄                       1クエリの課金上限GB (maximumBytesBilled, 空=無制限) 超過は課金前にエラー
more                       直前結果の次ページ
head <[p.]ds.t> [n]        先頭n行(課金なし tabledata.list)
ls [ds]                    dataset一覧 / table一覧
schema <[p.]ds.t>          スキーマ+メタ  (! REQUIRED, [] REPEATED)
projects                   参照可能project
usage                      この SA の今月/今日(PT)の課金対象量と定価換算 (JOBS_BY_USER, loc欄のregion, 既定US)
compact                    ログイン中の鍵の短縮形(~400字, PW欄にそのまま使える)
job <jobId> [loc]          ジョブ結果
cancel [jobId]             ジョブ取消(省略時=実行中)
load <[p.]ds.t> [WRITE_APPEND|WRITE_TRUNCATE|WRITE_EMPTY]  ファイル欄をロード(拡張子で形式, autodetect)
<GET|POST|PUT|PATCH|DELETE> <path> [json]  任意REST
  path: /v2/... = bigquery v2 | /upload/... | <svc>:/v1/... = <svc>.googleapis.com | https://*.googleapis.com/...
  svc略称: ${Object.entries(ALIAS).map(([a, s]) => `${a}=${s}`).join(' ')}
  projects/_ → 既定p。応答JSONは kind/etag/selfLink 除去
TSV: NULL=NULL, セル内 \\t \\n \\\\ はエスケープ, STRUCT/ARRAY/JSON はJSON, TIMESTAMP はISO(μs)`;

// ---------- pure helpers
const enc = new TextEncoder();
const b64uJson = (o) => b64u(enc.encode(JSON.stringify(o)));
const qs = (o) => new URLSearchParams(
  Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => [k, String(v)]),
).toString();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const isObj = (x) => typeof x === 'object' && x !== null && !Array.isArray(x);

const fmtBytes = (n) => {
  if (n === undefined) return undefined;
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const go = (v, i) => (v < 1024 || i === units.length - 1 ? `${+v.toFixed(1)}${units[i]}` : go(v / 1024, i + 1));
  return go(Number(n), 0);
};

// ID = 既定 project (空なら key から導出)。cred.compact は sessionStorage 保存と compact コマンド用
const parseCred = async (id, pw) => {
  const k = await parseKey(pw);
  const project = id.trim() || k.project;
  if (!project) throw new Error('ID(project) が空で key から project も導出できない');
  return Object.freeze({ ...k, project, compact: toCompact(k) });
};

// "[project.]dataset.table" — project 部分に "." を含む domain-scoped project も許す (右から解釈)
const tableRef = (s, defProject) => {
  const parts = s.replaceAll('`', '').trim().split('.');
  if (parts.length < 2 || parts.some((x) => !x)) throw new Error(`table 指定が不正: ${s}`);
  const tableId = parts.at(-1);
  const datasetId = parts.at(-2);
  const projectId = parts.length > 2 ? parts.slice(0, -2).join('.') : defProject;
  return Object.freeze({ projectId, datasetId, tableId });
};
const tablePath = (r) => `/v2/projects/${r.projectId}/datasets/${r.datasetId}/tables/${r.tableId}`;

const microsToIso = (s) => {
  if (!/^-?\d+$/.test(s)) return new Date(Number(s) * 1000).toISOString(); // float秒形式(念のため)
  const us = BigInt(s);
  const ms = us / 1000n - (us % 1000n < 0n ? 1n : 0n);
  const rem = us - ms * 1000n;
  const iso = new Date(Number(ms)).toISOString();
  return rem === 0n ? iso : iso.replace('Z', `${String(rem).padStart(3, '0')}Z`);
};

const cellToJs = (f, v) => {
  if (v === null || v === undefined) return null;
  if (f.mode === 'REPEATED') return v.map((x) => cellToJs({ ...f, mode: 'NULLABLE' }, x.v));
  switch (f.type) {
    case 'RECORD': case 'STRUCT':
      return Object.fromEntries(f.fields.map((sf, i) => [sf.name, cellToJs(sf, v.f[i].v)]));
    case 'TIMESTAMP': return microsToIso(v);
    case 'BOOLEAN': case 'BOOL': return v === 'true';
    case 'INTEGER': case 'INT64': return Number.isSafeInteger(Number(v)) ? Number(v) : v;
    case 'FLOAT': case 'FLOAT64': return Number.isFinite(Number(v)) ? Number(v) : v;
    case 'JSON': try { return JSON.parse(v); } catch { return v; }
    default: return v; // STRING, BYTES(base64), NUMERIC, DATE, TIME, DATETIME, GEOGRAPHY, RANGE, INTERVAL
  }
};

const tsvCell = (x) => (x === null ? 'NULL'
  : (typeof x === 'object' ? JSON.stringify(x) : String(x))
    .replaceAll('\\', '\\\\').replaceAll('\t', '\\t').replaceAll('\n', '\\n').replaceAll('\r', '\\r'));

const renderRows = (fields, rawRows, fmt) => {
  const rows = (rawRows ?? []).map((row) => fields.map((f, i) => cellToJs(f, row.f[i].v)));
  return fmt === 'json'
    ? JSON.stringify(rows.map((r) => Object.fromEntries(fields.map((f, i) => [f.name, r[i]]))))
    : [fields.map((f) => f.name).join('\t'), ...rows.map((r) => r.map(tsvCell).join('\t'))].join('\n');
};

const schemaLines = (fields, indent = '') => fields.flatMap((f) => [
  `${indent}${f.name} ${f.type}${f.mode === 'REQUIRED' ? '!' : f.mode === 'REPEATED' ? '[]' : ''}${f.description ? ` -- ${f.description.replaceAll('\n', ' ')}` : ''}`,
  ...(f.fields ? schemaLines(f.fields, `${indent}  `) : []),
]);

// kind/etag/selfLink と、*Reference と重複する id を除去してトークン節約
const strip = (x) => {
  if (Array.isArray(x)) return x.map(strip);
  if (!isObj(x)) return x;
  const hasRef = Object.keys(x).some((k) => k.endsWith('Reference'));
  return Object.fromEntries(Object.entries(x)
    .filter(([k]) => !['kind', 'etag', 'selfLink'].includes(k) && !(hasRef && k === 'id'))
    .map(([k, v]) => [k, strip(v)]));
};

// 本文行 + "# ..." メタ行。本文が空でも先頭に空行を出さない
const withMeta = (lines, m) => [...lines, `# ${m}`].join('\n');

const meta = (pairs) => pairs.filter(([, v]) => v !== undefined && v !== null && v !== false && v !== '')
  .map(([k, v]) => (v === true ? k : `${k}=${v}`)).join(' ');

// ---------- session state (このモジュール内のみで更新)
const state = { cred: null, key: null, nonce: '', mode: 'jwt', tok: null, more: null, cur: null, seq: 0 };

const project = () => $('p').value.trim() || state.cred.project;
const opts = () => {
  const max = Number($('max').value);
  if (!Number.isInteger(max) || max < 0) throw new Error(`max が不正: ${$('max').value}`);
  const gbText = $('gb').value.trim();
  const gb = gbText === '' ? undefined : Number(gbText);
  if (gb !== undefined && !(gb > 0)) throw new Error(`gb が不正: ${gbText} (空=無制限)`);
  return Object.freeze({ max, loc: $('loc').value.trim(), fmt: $('fmt').value, gb });
};

const signJwt = async (claims) => {
  const head = b64uJson({ alg: 'RS256', typ: 'JWT', kid: state.cred.kid });
  const body = b64uJson(claims);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', state.key, enc.encode(`${head}.${body}`));
  return `${head}.${body}.${b64u(new Uint8Array(sig))}`;
};

// 既定は self-signed JWT (token endpoint 不要)。401 なら OAuth token 交換にフォールバック。
const token = async () => {
  const now = Math.floor(Date.now() / 1000);
  if (state.tok && state.tok.exp - 120 > now) return state.tok.t;
  const iss = state.cred.email;
  if (state.mode === 'jwt') {
    state.tok = { t: await signJwt({ iss, sub: iss, scope: SCOPE, iat: now, exp: now + 3600 }), exp: now + 3600 };
    return state.tok.t;
  }
  const assertion = await signJwt({ iss, scope: SCOPE, aud: TOKEN_URL, iat: now, exp: now + 3600 });
  const r = await fetch(TOKEN_URL, {
    method: 'POST',
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }),
  });
  const j = await r.json();
  if (!r.ok) throw new Error(`token: ${j.error_description ?? j.error}`);
  state.tok = { t: j.access_token, exp: now + j.expires_in };
  return state.tok.t;
};

const resolveUrl = (path) => {
  const p = path.replace(/\/projects\/_(?=[/?]|$)/g, `/projects/${project()}`);
  if (/^https:\/\/[a-z0-9-]+\.googleapis\.com\//.test(p)) return p;
  if (p.startsWith('/v2/')) return `https://bigquery.googleapis.com/bigquery${p}`;
  if (p.startsWith('/')) return `https://bigquery.googleapis.com${p}`;
  const m = /^([a-z0-9-]+):(\/.*)$/.exec(p);
  if (m) return `https://${ALIAS[m[1]] ?? m[1]}.googleapis.com${m[2]}`;
  throw new Error(`path が不正: ${path}  (/v2/... | <svc>:/... | https://*.googleapis.com/...)`);
};

const errText = (status, data, text) => {
  const e = isObj(data) ? data.error : undefined;
  if (!isObj(e)) return `HTTP ${status} ${text.slice(0, 2000)}`;
  const reasons = [...new Set((e.errors ?? []).map((x) => x.reason).filter(Boolean))].join(',');
  return `HTTP ${status} ${e.status ?? ''}${reasons ? ` ${reasons}` : ''}: ${e.message}`;
};

const api = async (method, path, body, retried = false) => {
  const url = resolveUrl(path);
  const isBlob = body instanceof Blob;
  const res = await fetch(url, {
    method,
    headers: {
      authorization: `Bearer ${await token()}`,
      ...(body === undefined || isBlob ? {} : { 'content-type': 'application/json' }),
    },
    body: body === undefined || isBlob || typeof body === 'string' ? body : JSON.stringify(body),
  });
  if (res.status === 401 && state.mode === 'jwt' && !retried) {
    state.mode = 'oauth';
    state.tok = null;
    return api(method, path, body, true);
  }
  const text = await res.text();
  const data = (() => { try { return text ? JSON.parse(text) : null; } catch { return text; } })();
  if (!res.ok) throw new Error(errText(res.status, data, text));
  return data;
};

const listAll = async (path, key, cap = 20000) => {
  const go = async (acc, pageToken) => {
    const r = await api('GET', `${path}?${qs({ maxResults: 1000, pageToken })}`);
    const next = [...acc, ...(r?.[key] ?? [])];
    return r?.nextPageToken && next.length < cap ? go(next, r.nextPageToken) : next;
  };
  return go([], undefined);
};

// ---------- commands
const resultsPath = (ref, max, pageToken) => `/v2/projects/${ref.projectId}/queries/${ref.jobId}?${qs({
  location: ref.location, maxResults: max, pageToken, timeoutMs: 30000, 'formatOptions.useInt64Timestamp': true,
})}`;

const waitResults = async (ref, max, pageToken) => {
  state.cur = ref;
  const r = await api('GET', resultsPath(ref, max, pageToken));
  if (r.jobComplete) return r;
  setSt('run', `running job=${ref.jobId}`);
  return waitResults(ref, max, pageToken);
};

const renderQuery = (r, ref, o) => {
  const fields = r.schema?.fields;
  state.more = r.pageToken ? async () => renderQuery(await waitResults(ref, o.max, r.pageToken), ref, o) : null;
  const m = meta([
    ['job', ref.jobId], ['loc', ref.location], ['bytes', fmtBytes(r.totalBytesProcessed)],
    ['cache', r.cacheHit], ['affected', r.numDmlAffectedRows],
  ]);
  // DDL/DML は schema だけ返り totalRows が無い → ヘッダ不要
  if (!fields || (r.totalRows === undefined && !r.rows)) return `# ok ${m}`;
  const n = r.rows?.length ?? 0;
  return `${renderRows(fields, r.rows, o.fmt)}\n# rows=${n}/${r.totalRows} ${m}${r.pageToken ? ' | next: more' : ''}`;
};

const query = async (sql, dry) => {
  if (!sql) throw new Error('SQL が空');
  const o = opts();
  const r0 = await api('POST', `/v2/projects/${project()}/queries`, {
    query: sql, useLegacySql: false, maxResults: o.max, timeoutMs: 30000, dryRun: dry,
    location: o.loc || undefined, formatOptions: { useInt64Timestamp: true },
    maximumBytesBilled: o.gb === undefined ? undefined : String(Math.floor(o.gb * 1e9)),
  });
  if (dry) return [`# dry ok bytes=${fmtBytes(r0.totalBytesProcessed)}`, ...schemaLines(r0.schema?.fields ?? [])].join('\n');
  const ref = r0.jobReference;
  return renderQuery(r0.jobComplete ? r0 : await waitResults(ref, o.max), ref, o);
};

const jobResults = async (arg) => {
  const [jobId, location] = arg.split(/\s+/);
  if (!jobId) throw new Error('job <jobId> [loc]');
  const o = opts();
  const ref = { projectId: project(), jobId, location: location || o.loc || undefined };
  return renderQuery(await waitResults(ref, o.max), ref, o);
};

const cancel = async (arg) => {
  const ref = arg ? { projectId: project(), jobId: arg, location: opts().loc || undefined } : state.cur;
  if (!ref) throw new Error('取消対象のジョブが無い');
  const r = await api('POST', `/v2/projects/${ref.projectId}/jobs/${ref.jobId}/cancel?${qs({ location: ref.location })}`);
  return `# cancel requested job=${ref.jobId} state=${r?.job?.status?.state}`;
};

const ls = async (arg) => {
  if (!arg) {
    const ds = await listAll(`/v2/projects/${project()}/datasets`, 'datasets');
    return withMeta(ds.map((d) => `${d.datasetReference.datasetId}\t${d.location}`), `datasets=${ds.length} p=${project()}`);
  }
  const [p, d] = arg.includes('.') ? [arg.slice(0, arg.lastIndexOf('.')), arg.slice(arg.lastIndexOf('.') + 1)] : [project(), arg];
  const ts = await listAll(`/v2/projects/${p}/datasets/${d}/tables`, 'tables');
  return withMeta(ts.map((t) => [
    t.tableReference.tableId, t.type,
    t.timePartitioning ? `part=${t.timePartitioning.type}(${t.timePartitioning.field ?? '_PARTITIONTIME'})` : '',
    t.rangePartitioning ? `part=RANGE(${t.rangePartitioning.field})` : '',
    t.clustering ? `cluster=${t.clustering.fields.join(',')}` : '',
  ].filter(Boolean).join('\t')), `tables=${ts.length} ds=${p}.${d}`);
};

const schema = async (arg) => {
  const t = await api('GET', tablePath(tableRef(arg, project())));
  const tp = t.timePartitioning;
  const head = meta([
    ['type', t.type], ['rows', t.numRows], ['bytes', fmtBytes(t.numBytes)], ['loc', t.location],
    ['part', tp ? `${tp.type}(${tp.field ?? '_PARTITIONTIME'})` : t.rangePartitioning ? `RANGE(${t.rangePartitioning.field})` : undefined],
    ['requirePartitionFilter', t.requirePartitionFilter], ['cluster', t.clustering?.fields.join(',')],
    ['modified', t.lastModifiedTime && new Date(Number(t.lastModifiedTime)).toISOString()],
    ['expires', t.expirationTime && new Date(Number(t.expirationTime)).toISOString()],
  ]);
  const view = t.view?.query ?? t.materializedView?.query;
  return [
    `# ${head}`,
    ...(t.description ? [`# desc: ${t.description.replaceAll('\n', ' ')}`] : []),
    ...(t.labels ? [`# labels: ${JSON.stringify(t.labels)}`] : []),
    ...schemaLines(t.schema?.fields ?? []),
    ...(view ? ['# view query:', view] : []),
  ].join('\n');
};

const headRows = async (arg) => {
  const [tbl, nStr] = arg.split(/\s+/);
  const ref = tableRef(tbl ?? '', project());
  const o = opts();
  const n = nStr ? Number(nStr) : Math.min(o.max, 20);
  if (!Number.isInteger(n) || n < 0) throw new Error(`n が不正: ${nStr}`);
  const { schema: s } = await api('GET', `${tablePath(ref)}?fields=schema`);
  const page = async (pageToken) => {
    const r = await api('GET', `${tablePath(ref)}/data?${qs({ maxResults: n, pageToken, 'formatOptions.useInt64Timestamp': true })}`);
    state.more = r.pageToken ? () => page(r.pageToken) : null;
    return `${renderRows(s.fields, r.rows, o.fmt)}\n# rows=${r.rows?.length ?? 0}/${r.totalRows}${r.pageToken ? ' | next: more' : ''}`;
  };
  return page(undefined);
};

// 課金データは遅延するので、ジョブ履歴 (即時反映) から集計する。定価 $6.25/TiB、無料枠 1TiB/月は請求アカウント全体で別途
const USD_PER_TIB = 6.25;
const usage = async () => {
  const region = (opts().loc || 'US').toLowerCase();
  const sql = `SELECT COUNT(*) AS jobs, COUNTIF(error_result IS NOT NULL) AS errors,
  IFNULL(SUM(total_bytes_billed), 0) AS month_b,
  IFNULL(SUM(IF(creation_time >= TIMESTAMP(DATETIME_TRUNC(CURRENT_DATETIME('America/Los_Angeles'), DAY), 'America/Los_Angeles'), total_bytes_billed, 0)), 0) AS today_b,
  IFNULL(MAX(total_bytes_billed), 0) AS max_b
FROM \`${project()}\`.\`region-${region}\`.INFORMATION_SCHEMA.JOBS_BY_USER
WHERE creation_time >= TIMESTAMP_TRUNC(CURRENT_TIMESTAMP(), MONTH) AND job_type = 'QUERY'`;
  const r = await api('POST', `/v2/projects/${project()}/queries`, { query: sql, useLegacySql: false, timeoutMs: 30000, location: opts().loc || 'US' });
  const done = r.jobComplete ? r : await waitResults(r.jobReference, 1);
  const [jobs, errors, monthB, todayB, maxB] = done.rows[0].f.map((c) => Number(c.v));
  const usd = (b) => `$${(b / 1024 ** 4 * USD_PER_TIB).toFixed(4)}`;
  return `# usage sa=${state.cred.email} p=${project()} region-${region}
month\tjobs=${jobs} errors=${errors} billed=${fmtBytes(monthB)} ${usd(monthB)}
today(PT)\tbilled=${fmtBytes(todayB)} ${usd(todayB)}
max1query\tbilled=${fmtBytes(maxB)}
# 定価換算 ($${USD_PER_TIB}/TiB)。無料枠 1TiB/月 (請求アカウント全体) 控除前。この集計自体も最低 10MB 課金`;
};

const projects = async () => {
  const ps = await listAll('/v2/projects', 'projects');
  return withMeta(ps.map((p) => `${p.projectReference.projectId}\t${p.friendlyName ?? ''}`), `projects=${ps.length}`);
};

const waitJob = async (ref) => {
  const j = await api('GET', `/v2/projects/${ref.projectId}/jobs/${ref.jobId}?${qs({ location: ref.location })}`);
  if (j.status.state !== 'DONE') {
    setSt('run', `running job=${ref.jobId} ${j.status.state}`);
    await sleep(1500);
    return waitJob(ref);
  }
  const e = j.status.errorResult;
  if (e) throw new Error(`job=${ref.jobId} ${e.reason}: ${e.message}${(j.status.errors ?? []).slice(0, 5).map((x) => `\n  ${x.message}`).join('')}`);
  const l = j.statistics?.load;
  return `# ok ${meta([['job', ref.jobId], ['rows', l?.outputRows], ['bytes', fmtBytes(l?.outputBytes)], ['bad', l?.badRecords]])}`;
};

const load = async (arg) => {
  const [tbl, disp = 'WRITE_APPEND'] = arg.split(/\s+/);
  if (!DISPOSITIONS.includes(disp)) throw new Error(`disposition が不正: ${disp}`);
  const file = $('file').files?.[0];
  if (!file) throw new Error('ファイル欄でファイルを選択してから load');
  const ext = file.name.split('.').pop().toLowerCase();
  const sourceFormat = LOAD_FORMATS[ext];
  if (!sourceFormat) throw new Error(`未対応の拡張子: .${ext} (${Object.keys(LOAD_FORMATS).join(' ')})`);
  const o = opts();
  const body = {
    jobReference: { projectId: project(), location: o.loc || undefined },
    configuration: {
      load: {
        destinationTable: tableRef(tbl ?? '', project()), sourceFormat, writeDisposition: disp, autodetect: true,
        ...(ext === 'tsv' ? { fieldDelimiter: '\t' } : {}),
      },
    },
  };
  const b = `bqp${crypto.randomUUID()}`;
  const blob = new Blob([
    `--${b}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(body)}\r\n--${b}\r\nContent-Type: application/octet-stream\r\n\r\n`,
    file, `\r\n--${b}--`,
  ], { type: `multipart/related; boundary=${b}` });
  const job = await api('POST', `/upload/bigquery/v2/projects/${project()}/jobs?uploadType=multipart`, blob);
  state.cur = job.jobReference;
  return waitJob(job.jobReference);
};

const rest = async (method, arg) => {
  const m = /^(\S+)\s*([\s\S]*)$/.exec(arg);
  if (!m) throw new Error(`${method} <path> [json]`);
  const bodyText = m[2].trim();
  const body = bodyText ? JSON.stringify(JSON.parse(bodyText)) : undefined;
  const r = await api(method, m[1], body);
  return r === null ? '# ok (empty)' : typeof r === 'string' ? r : JSON.stringify(strip(r));
};

const dispatch = async (s) => {
  const m = /^(\S+)\s*([\s\S]*)$/.exec(s);
  if (!m) return helpText(state.nonce);
  const [, head, arg] = m;
  const h = head.toLowerCase();
  switch (h) {
    case 'help': return helpText(state.nonce);
    case 'ls': return ls(arg.trim());
    case 'schema': case 'desc': return schema(arg.trim());
    case 'head': return headRows(arg.trim());
    case 'projects': return projects();
    case 'usage': return usage();
    case 'compact': return state.cred.compact;
    case 'dry': return query(arg.trim(), true);
    case 'job': return jobResults(arg.trim());
    case 'cancel': return cancel(arg.trim());
    case 'load': return load(arg.trim());
    case 'more':
      if (!state.more) throw new Error('次ページなし');
      return state.more();
    case 'get': case 'post': case 'put': case 'patch': case 'delete':
      return rest(head.toUpperCase(), arg);
    default: return query(s, false);
  }
};

// ---------- UI
const setSt = (s, text) => {
  const el = $('st');
  el.dataset.s = s;
  el.textContent = `${text} | k=${state.nonce}`;
  document.title = `BQ ${s}`;
};

const exec = async (cmd) => {
  const seq = ++state.seq;
  const t0 = performance.now();
  setSt('run', 'running');
  $('out').textContent = '';
  try {
    const text = await dispatch(cmd.trim());
    if (seq !== state.seq) return;
    $('out').textContent = text;
    setSt('ok', `ok ${((performance.now() - t0) / 1000).toFixed(1)}s`);
  } catch (e) {
    if (seq !== state.seq) return;
    $('out').textContent = `ERROR ${e instanceof Error ? e.message : String(e)}`;
    setSt('err', 'err');
  }
};

const fromHash = () => {
  if (!state.cred || location.hash.length < 2) return;
  const h = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, '', location.pathname + location.search); // 同じURLへの再遷移でも hashchange が起きるように消す
  if (h.get('k') !== state.nonce) {
    $('out').textContent = 'ERROR hash の k が一致しない (k は #st に表示)';
    setSt('err', 'err');
    return;
  }
  for (const k of ['p', 'loc', 'max', 'fmt', 'gb']) if (h.has(k)) $(k).value = h.get(k);
  const q = h.get('q');
  if (q !== null) {
    $('cmd').value = q;
    exec(q);
  }
};

const enter = async (cred, nonce) => {
  state.cred = cred;
  state.nonce = nonce;
  state.mode = 'jwt';
  state.tok = null;
  state.key = await importSigningKey(cred.jwk);
  $('login').hidden = true;
  $('app').hidden = false;
  $('p').value = cred.project;
  $('who').textContent = cred.email;
  $('helptext').textContent = helpText(nonce);
  setSt('ok', 'ready');
  fromHash();
};

const boot = () => {
  const saved = sessionStorage.getItem(STORE);
  if (saved) {
    const { id, compact, nonce } = JSON.parse(saved);
    parseCred(id, compact).then((cred) => enter(cred, nonce)).catch((e) => { sessionStorage.removeItem(STORE); alert(e.message); location.reload(); });
  } else {
    $('login').hidden = false;
  }

  $('login').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const f = new FormData(form);
    try {
      const id = String(f.get('username') ?? '');
      const cred = await parseCred(id, String(f.get('password') ?? ''));
      const nonce = b64u(crypto.getRandomValues(new Uint8Array(6)));
      await enter(cred, nonce);
      sessionStorage.setItem(STORE, JSON.stringify({ id, compact: cred.compact, nonce }));
      form.reset();
      await exec('projects'); // 疎通確認
    } catch (e) {
      alert(`login failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  });

  $('shrink').addEventListener('click', async () => {
    try {
      const k = await parseKey($('pw').value);
      const c = toCompact(k);
      $('pw').value = c;
      $('compact').value = c;
      $('compact').hidden = false;
    } catch (e) {
      alert(`短縮失敗: ${e instanceof Error ? e.message : String(e)}`);
    }
  });

  $('run').addEventListener('submit', (ev) => { ev.preventDefault(); exec($('cmd').value); });
  $('cmd').addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && (ev.metaKey || ev.ctrlKey)) { ev.preventDefault(); exec($('cmd').value); }
  });
  $('logout').addEventListener('click', () => { sessionStorage.removeItem(STORE); location.replace(location.pathname); });
  addEventListener('hashchange', fromHash);
};

boot();
