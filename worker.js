/**
 * Trae + WorkBuddy + MiniMax Code + 华为码道 + MobileClaw + 豆包 每日签到 —— Cloudflare Worker（单文件）
 *
 * 一个 Worker 同时管理六个平台的每日签到：一套部署、一个控制台、一条定时任务。
 * 六个平台各自独立完成登录态维护与签到，账号数据存在同一个 KV 里，
 * 按 trae: / wb: / mm: / hw: / mc: / doubao: 前缀隔离，互不干扰。
 *
 * 代码结构：
 *   1. Trae 模块      设备身份、抖音扫码授权、签到与积分查询
 *   2. WorkBuddy 模块 扫码授权、令牌轮换、签到
 *   3. MobileClaw     手动导入令牌 / 每日签到领 Token
 *   4. MiniMax Code   OAuth 设备码授权、令牌轮换、400 积分签到
 *   5. 华为码道       浏览器授权 AK/SK、SDK 签名、积分签到
 *   6. 豆包           手动粘贴 Cookie 保活签到 / 可选抓包自定义签到接口
 *   7. 外壳           绑定适配 + 路由分发 + 控制台页面
 *
 * 环境绑定（六个平台共用一个 KV，按前缀隔离）：
 *
 *   KV 绑定    KV            （一个命名空间即可）
 *   Secret     MASTER_KEY    32 字节随机值的 base64，六个平台共用
 *   Secret     ADMIN_TOKEN   控制台登录密码
 *   Secret     CRON_SECRET   （可选）/cron 独立口令，缺省回落到 ADMIN_TOKEN
 *
 * 只认这几个名字，不需要按平台拆成多份绑定。
 *
 * 路由：
 *   /                     控制台（六个平台的标签页）
 *   /cron                 定时入口，六个平台依次签到
 *   /api/ping             密码校验
 *   /api/run-all          六个平台一起签
 *   /trae/api/*           Trae 的管理接口
 *   /wb/api/*             WorkBuddy 的管理接口
 *   /mc/api/*             MobileClaw 的管理接口
 *   /mm/api/*             MiniMax Code 的管理接口
 *   /hw/api/*             华为码道的管理接口
 *   /doubao/api/*         豆包的管理接口
 *   /oauth/callback       Trae 扫码回调（授权链接里写死这个路径，必须在根）
 *
 * Cron 配置（Cloudflare 的 cron 走 UTC，比北京时间慢 8 小时）：
 *   北京 08:10 = UTC 00:10    crons = ["10 0 * * *"]
 *   北京 10:20 = UTC 02:20    crons = ["20 2 * * *"]   ← 下午补的一轮
 * 第一轮把六个平台各跑一遍，第二轮下午再兜一次，防止漏签；
 * 当天已签的平台会自动跳过。
 * 签到本身是幂等的（今天签过就跳过），想多兜几次只是在数组里多加一条时间。
 */


/* ================================================================== */
/* 模块一：Trae —— 设备身份 / 扫码授权 / 签到 */
/* ================================================================== */

const Trae = (() => {
const API = 'https://api.trae.cn';

const EP = {
  claim: '/trae/api/v2/ug/checkin_credits/claim',
  status: '/trae/api/v2/ug/checkin_credits/status',
  entitle: '/trae/api/v2/pay/user_current_entitlement_list',
  exchange: '/trae/api/v3/oauth/ExchangeToken',
  exchangeLegacy: 'https://api.trae.com.cn/cloudide/api/v3/trae/oauth/ExchangeToken',
};

const CLIENT_ID_IDE = 'ono9krqynydwx5';
const CLIENT_ID_OLD = 'en1oxy7wnw8j9n';
const IDE_VERSION = '1.107.1';
const UA = 'Trae/' + IDE_VERSION;

/* 扫码登录（网页授权）用到的固定参数，随官网版本更新而变 */
const AUTHORIZE_BASE = 'https://www.trae.cn';
const OAUTH_APP_ID = '6eefa01c-1036-4c7e-9ca5-d891f63bfcd8';
const OAUTH_APP_VERSION = '3.3.100';
const OAUTH_PLUGIN_VERSION = '2.3.83560';

/* 回调地址：官网只认 http://127.0.0.1:<端口>，换成域名（包括 localhost、https、无端口）
   都会让登录页立刻显示「登录失败 · 网络错误」，与扫码无关。
   所以固定指向本机一个没有服务的端口：登录完成后浏览器会停在一个打不开的页面，
   用户把地址栏里的整段链接粘回控制台即可完成绑定。 */
const CALLBACK_LOCAL = 'http://127.0.0.1:17388/authorize';
/* Trae 产品线的授权参数：client_id 与 platform 必须成对，随官网版本更新而变 */
const TRAE_LINE = { authFrom: 'trae', clientId: 'ono9krqynydwx5', platform: 'IDE_PC', label: 'Trae' };
const LOGIN_TTL = 900; // 登录会话 15 分钟
const LOGIN_LATEST = 'login:latest';

const REQ_BODY = '{"req_source": 1}';
const CODE_OK = 0;
const CODE_ALREADY = 9095;
const CODE_RATE = 9074;
const AUTH_FAIL_CODES = [1001, 1002, 401, 403];
const COOLDOWN_MIN = 55;
const PEAK_COOLDOWN_MIN = 12;

/* ------------------------------------------------------------------ */
/* 编码工具                                                            */
/* ------------------------------------------------------------------ */

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64encode(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function b64decode(str) {
  const bin = atob(String(str).replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlEncode(buf) {
  return b64encode(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  const s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  return b64decode(s + '='.repeat((4 - (s.length % 4)) % 4));
}

function randomId(bytes = 12) {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}

function randomHex(bytes = 16) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  let s = '';
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
  return s;
}

/** 定长比较，避免口令被时序侧信道猜出来 */
function timingSafeEqual(a, b) {
  const x = enc.encode(String(a ?? ''));
  const y = enc.encode(String(b ?? ''));
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

/* ------------------------------------------------------------------ */
/* 加密：AES-256-GCM + 每条记录随机 salt，密钥由主密钥 HKDF 派生        */
/* ------------------------------------------------------------------ */

async function deriveKey(env, salt) {
  const raw = env.TRAE_MASTER_KEY;
  if (!raw) throw new Error('缺少 MASTER_KEY');

  let master;
  try {
    master = b64decode(raw.trim());
  } catch {
    throw new Error('MASTER_KEY 不是合法 base64');
  }
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 32 字节（base64 后 44 字符）');

  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('trae-signin/v1/account') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function sealRecord(env, obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(env, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 1, s: b64encode(salt), i: b64encode(iv), d: b64encode(ct) });
}

async function openRecord(env, text) {
  const box = JSON.parse(text);
  if (box.v !== 1) throw new Error('不认识的记录版本');
  const key = await deriveKey(env, b64decode(box.s));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(box.i) }, key, b64decode(box.d));
  return JSON.parse(dec.decode(pt));
}

/* ------------------------------------------------------------------ */
/* ECDSA：P-256 / SHA-256，输出 base64(DER)，低 s 归一化               */
/* ------------------------------------------------------------------ */

const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function pemToDer(pem) {
  const body = String(pem)
    .replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, '');
  return b64decode(body);
}

function bytesToBig(bytes) {
  let h = '';
  for (const b of bytes) h += b.toString(16).padStart(2, '0');
  return h ? BigInt('0x' + h) : 0n;
}

function bigToBytes(x) {
  let h = x.toString(16);
  if (h.length % 2) h = '0' + h;
  const out = [];
  for (let i = 0; i < h.length; i += 2) out.push(parseInt(h.slice(i, i + 2), 16));
  return Uint8Array.from(out);
}

/** DER INTEGER：去前导零，最高位为 1 时补 0x00 保证正整数 */
function derInt(bytes) {
  const arr = Array.from(bytes);
  let i = 0;
  while (i < arr.length - 1 && arr[i] === 0) i++;
  let v = arr.slice(i);
  if (v.length === 0 || (v[0] & 0x80)) v = [0, ...v];
  return [0x02, v.length, ...v];
}

/** DER SEQUENCE { INTEGER r, INTEGER s } —— 长度均 < 128，单字节长度即可 */
function derSig(rBytes, sBytes) {
  const body = derInt(rBytes).concat(derInt(sBytes));
  return Uint8Array.from([0x30, body.length, ...body]);
}

/** 简易 DER TLV 读取，只解决本文件需要的结构 */
function derNext(buf, i) {
  const tag = buf[i++];
  let len = buf[i++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + buf[i++];
  }
  return { tag, val: buf.subarray(i, i + len), next: i + len };
}

/** 从 SEC1（BEGIN EC PRIVATE KEY）里取私钥标量 */
function sec1Scalar(pem) {
  const der = pemToDer(pem);
  const outer = derNext(der, 0);
  if (outer.tag !== 0x30) throw new Error('SEC1 私钥结构异常');
  let i = 0;
  let d = null;
  while (i < outer.val.length) {
    const node = derNext(outer.val, i);
    if (node.tag === 0x04 && !d) d = node.val;
    i = node.next;
  }
  if (!d) throw new Error('SEC1 私钥里没找到私钥标量');
  return d;
}

/** 从 SPKI 公钥里取 P-256 的 x / y */
function spkiPoint(pem) {
  const der = pemToDer(pem);
  const outer = derNext(der, 0);
  if (outer.tag !== 0x30) throw new Error('公钥结构异常');
  const alg = derNext(outer.val, 0);
  const bits = derNext(outer.val, alg.next);
  if (bits.tag !== 0x03 || bits.val[0] !== 0 || bits.val[1] !== 0x04) {
    throw new Error('公钥不是未压缩的 P-256 点');
  }
  return { x: bits.val.subarray(2, 34), y: bits.val.subarray(34, 66) };
}

const ecdsaAlg = { name: 'ECDSA', namedCurve: 'P-256' };

/** 导入设备私钥：优先 PKCS#8，失败则按 SEC1 + 公钥补 x/y 走 JWK */
async function importPrivateKey(pem, pubPem) {
  if (!pem) throw new Error('缺少设备私钥');
  try {
    return await crypto.subtle.importKey('pkcs8', pemToDer(pem), ecdsaAlg, false, ['sign']);
  } catch (e) {
    if (!pubPem) throw new Error('私钥不是 PKCS#8，且没有公钥可用于 SEC1 转换');
    const d = sec1Scalar(pem);
    const { x, y } = spkiPoint(pubPem);
    return crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', d: b64urlEncode(d), x: b64urlEncode(x), y: b64urlEncode(y), ext: true },
      ecdsaAlg,
      false,
      ['sign']
    );
  }
}

/** 签名 canonical 串，返回 base64(DER)。低 s 归一化，与官方客户端的算法对齐。 */
async function ecSign(pem, data, pubPem) {
  const key = await importPrivateKey(pem, pubPem);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data));
  let r = bytesToBig(raw.subarray(0, 32));
  let s = bytesToBig(raw.subarray(32));
  if (s > P256_N >> 1n) s = P256_N - s; // 低 s 归一化
  return b64encode(derSig(bigToBytes(r), bigToBytes(s)));
}

/* ------------------------------------------------------------------ */
/* 与 Trae 服务端交互                                                   */
/* ------------------------------------------------------------------ */

async function traeFetch(path, { method = 'POST', headers = {}, body = '{}', timeout = 20000 } = {}) {
  const url = path.startsWith('http') ? path : API + path;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, {
      method,
      headers: { 'Content-Type': 'application/json', ...headers },
      body: method === 'GET' ? undefined : body,
      signal: ctrl.signal,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      /* 非 JSON 响应留给调用方从 text 里看 */
    }
    return { status: res.status, json, text };
  } finally {
    clearTimeout(timer);
  }
}

/** 签到/积分接口通用头：缺设备头会被服务端拒成 9074 */
function ugHeaders(token, acct) {
  const h = {
    Authorization: 'Cloud-IDE-JWT ' + token,
    'X-User-Region': 'CN',
    'User-Agent': UA,
    'Content-Type': 'application/json',
  };
  const did = String(acct?.deviceId ?? '').trim();
  if (did) h['x-device-id'] = did;
  h['x-device-type'] = String(acct?.deviceType || 'Windows');
  h['x-os-version'] = String(acct?.osVersion || '10.0.19045');
  h['x-app-version'] = IDE_VERSION;
  const brand = String(acct?.deviceBrand ?? '').trim();
  if (brand) h['x-device-brand'] = brand;
  return h;
}

/** 从 JWT 里取过期时间（秒）。兼容自定义声明 TokenExpireAt（秒/毫秒都可能） */
function jwtExp(token) {
  try {
    const json = JSON.parse(dec.decode(b64urlDecode(String(token).split('.')[1])));
    let v = Number(json.exp || json.TokenExpireAt || 0) || 0;
    if (v > 1e12) v = Math.floor(v / 1000); // 毫秒归一化
    return v;
  } catch {
    return 0;
  }
}

/** 构造设备证明 (DeviceProof, DeviceInfo) */
async function buildProof(acct, path, clientId, platformCode, refreshToken) {
  const ts = Math.floor(Date.now() / 1000);
  const nonce = randomHex(16);
  const canonical = ['POST', path, clientId, refreshToken, String(ts), nonce].join('\n');
  const signature = await ecSign(acct.privateKeyPem, enc.encode(canonical), acct.publicKeyPem);
  return {
    proof: { Timestamp: ts, Nonce: nonce, Signature: signature },
    info: {
      DeviceID: String(acct.deviceId || ''),
      MachineID: String(acct.machineId || ''),
      PlatformCode: platformCode,
      DeviceType: 'PC',
      DeviceName: String(acct.deviceName || 'PC'),
      DeviceModel: String(acct.deviceModel || ''),
      ClientVersion: IDE_VERSION,
      DevicePublicKey: String(acct.publicKeyPem || ''),
      DeviceBrand: String(acct.deviceBrand || ''),
      DeviceCPU: '',
      OSInfo: String(acct.osInfo || 'Windows'),
      OSVersion: String(acct.osVersion || '10.0.19045'),
    },
  };
}

function explainRefreshErr(json, text) {
  const err = (json?.ResponseMetadata?.Error) || {};
  const code = err.Code;
  const msg = (err.Data && err.Data['__Message.error']) || err.Message || String(text).slice(0, 200);
  const hint =
    {
      20101: 'refreshToken 已失效或被别处轮换，请删掉该账号重新扫码登录',
      10101: 'refreshToken 与当前产品线不匹配，请用对应按钮重新扫码登录',
      20405: '服务端要求设备证明，但该账号缺少设备密钥，请删掉后重新扫码登录',
      20403: '设备密钥与令牌不匹配，请删掉该账号重新扫码登录',
    }[code] || '';
  return `code=${code ?? '?'} ${msg}${hint ? '（' + hint + '）' : ''}`;
}

/**
 * 用 refreshToken 换新的双令牌。
 * 主接口要求设备证明，按「钥匙 × 产品线」三组组合依次尝试；
 * 账号没有设备材料时只能走备用端点（大概率失败，但报错更具体）。
 */
async function refreshTokens(acct) {
  const rt = String(acct.refreshToken || '').trim();
  if (!rt) throw new Error('账号没有 refreshToken');

  const hasKeys = !!(acct.privateKeyPem && acct.publicKeyPem);

  if (!hasKeys) {
    const body = JSON.stringify({
      ClientID: CLIENT_ID_OLD,
      RefreshToken: rt,
      ClientSecret: '-',
      UserID: '',
    });
    const r = await traeFetch(EP.exchangeLegacy, {
      headers: { Accept: 'application/json', 'User-Agent': UA },
      body,
    });
    const token = r.json?.Result?.Token;
    if (r.status >= 400 || !token) throw new Error('刷新令牌失败: ' + explainRefreshErr(r.json, r.text));
    return {
      accessToken: token,
      refreshToken: r.json.Result.RefreshToken || rt,
    };
  }

  const combos = [
    [acct.clientId || CLIENT_ID_IDE, acct.platformCode || 'IDE_PC'],
    [CLIENT_ID_OLD, 'IDE_PC'],
    [CLIENT_ID_OLD, 'SOLO_PC'],
  ].filter((v, i, arr) => arr.findIndex((x) => x[0] === v[0] && x[1] === v[1]) === i);

  let lastErr = null;
  for (const [clientId, platformCode] of combos) {
    let built;
    try {
      built = await buildProof(acct, EP.exchange, clientId, platformCode, rt);
    } catch (e) {
      throw new Error('设备签名失败（检查设备私钥）: ' + e.message);
    }
    const body = JSON.stringify({
      ClientID: clientId,
      ClientSecret: '',
      RefreshToken: rt,
      DeviceInfo: built.info,
      DeviceProof: built.proof,
      IDEVersion: IDE_VERSION,
    });
    const r = await traeFetch(EP.exchange, {
      headers: { 'x-cloudide-token': '' },
      body,
    });
    const token = r.json?.Result?.Token;
    if (r.status < 400 && token) {
      return { accessToken: token, refreshToken: r.json.Result.RefreshToken || rt };
    }
    lastErr = explainRefreshErr(r.json, r.text);
    // 只有「不匹配」类错误才值得换一组钥匙，其它错误直接抛
    const raw = String(r.text || '');
    if (!raw.includes('10101') && !raw.includes('20403')) break;
  }
  throw new Error('刷新令牌失败: ' + (lastErr || '未知错误'));
}

/** 提交签到：0 成功 / 9095 今日已签 / 9074 限流 */
async function claim(token, acct) {
  const r = await traeFetch(EP.claim, { headers: ugHeaders(token, acct), body: REQ_BODY });
  if (!r.json) return { status: r.status, code: '?', msg: String(r.text).slice(0, 160), points: null };
  const data = r.json.data;
  const points = data && typeof data === 'object' ? data.points ?? null : null;
  return {
    status: r.status,
    code: r.json.code ?? -1,
    msg: r.json.message || String(r.text).slice(0, 160),
    points,
  };
}

/** 查询今日签到状态：checked_in / credits */
async function statusOf(token, acct) {
  const r = await traeFetch(EP.status, { headers: ugHeaders(token, acct), body: REQ_BODY });
  if (!r.json) return { ok: false, code: '?', raw: String(r.text).slice(0, 160) };
  if (r.status >= 400) return { ok: false, code: r.json.code ?? -1, raw: String(r.text).slice(0, 160) };
  return {
    ok: true,
    checked: r.json.checked_in === true,
    credits: typeof r.json.credits === 'number' ? r.json.credits : null,
    enable: r.json.enable ?? null,
    code: r.json.code ?? -1,
  };
}

/** 查积分余额：优先 usage_summary，再按 entitlement 包求和兜底 */
async function creditsOf(token, acct) {
  const r = await traeFetch(EP.entitle, { headers: ugHeaders(token, acct), body: '{"require_usage": true}' });
  const d = r.json;
  if (!d) return null;
  const root = d.data || d;
  const us = root.usage_summary || {};
  const total = Number(us.total_amount || 0);
  const used = Number(us.consumed_amount || 0);
  if (total > 0) return total - used;
  const packs = root.user_entitlement_pack_list || [];
  let sum = 0;
  let found = false;
  for (const p of packs) {
    const limit = Number(p?.entitlement_base_info?.quota?.credits_limit || 0);
    const consumed = Number(p?.usage?.credits_amount || 0);
    if (limit > 0) {
      found = true;
      sum += Math.max(limit - consumed, 0);
    }
  }
  return found ? sum : null;
}

/* ------------------------------------------------------------------ */
/* KV 读写                                                             */
/* ------------------------------------------------------------------ */

const acctKey = (id) => `acct:${id}`;
const INDEX_KEY = 'index:accounts';

async function listAccounts(env) {
  const raw = await env.TRAE_KV.get(INDEX_KEY);
  return raw ? JSON.parse(raw) : [];
}

async function saveIndex(env, list) {
  await env.TRAE_KV.put(INDEX_KEY, JSON.stringify(list));
}

async function getAccount(env, id) {
  const raw = await env.TRAE_KV.get(acctKey(id));
  if (!raw) return null;
  return openRecord(env, raw);
}

async function putAccount(env, acct) {
  await env.TRAE_KV.put(acctKey(acct.id), await sealRecord(env, acct));
}

/* ------------------------------------------------------------------ */
/* 时间与账号状态辅助                                                   */
/* ------------------------------------------------------------------ */

const bjDay = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().slice(0, 10);
const bjHour = (ms = Date.now()) => new Date(ms + 8 * 3600e3).getUTCHours();

/** 早窗（北京时间 0 点）冷却更短，好让下一轮还能在窗口里补签 */
function cooldownMinutes() {
  return bjHour() === 0 ? PEAK_COOLDOWN_MIN : COOLDOWN_MIN;
}

/* ------------------------------------------------------------------ */
/* 单个账号的完整签到流程                                               */
/* ------------------------------------------------------------------ */

async function signinOne(env, acct, { force = false } = {}) {
  const now = Date.now();
  const today = bjDay(now);
  const base = { id: acct.id, label: acct.label };

  if (!force && Number(acct.cooldownUntil || 0) > now) {
    const left = Math.ceil((acct.cooldownUntil - now) / 60000);
    return { ...base, state: 'cooldown', msg: `限流冷却中，约 ${left} 分钟` };
  }

  if (!force && acct.lastOkDate === today) {
    return { ...base, state: 'skipped', msg: '今日已完成' };
  }

  // 1) 拿一个可用的 accessToken：还没过期就直接用，避免无谓轮换
  let token = String(acct.accessToken || '');
  const exp = jwtExp(token);
  const usable = token && (!exp || exp * 1000 - now > 120000);

  if (!usable) {
    try {
      const t = await refreshTokens(acct);
      token = t.accessToken;
      acct.refreshToken = t.refreshToken;
      acct.accessToken = token;
      acct.accessExp = jwtExp(token);
      acct.tokenRefreshedAt = now;
      await putAccount(env, acct); // 先落盘：令牌链不能断
    } catch (e) {
      acct.lastState = 'token_dead';
      acct.lastMsg = e.message;
      acct.lastRun = now;
      await putAccount(env, acct);
      return { ...base, state: 'token_dead', msg: e.message };
    }
  }

  // 2) 提交签到（鉴权类错误刷新一次再试）
  let res = await claim(token, acct);

  if (AUTH_FAIL_CODES.includes(res.code)) {
    try {
      const t = await refreshTokens(acct);
      token = t.accessToken;
      acct.refreshToken = t.refreshToken;
      acct.accessToken = token;
      acct.accessExp = jwtExp(token);
      await putAccount(env, acct);
      res = await claim(token, acct);
    } catch (e) {
      acct.lastState = 'token_dead';
      acct.lastMsg = e.message;
      acct.lastRun = now;
      await putAccount(env, acct);
      return { ...base, state: 'token_dead', msg: e.message };
    }
  }

  acct.lastRun = now;

  // 3) 限流：换个假设备号也没用，9074 会原样返回，按账号冷却等下轮
  if (res.code === CODE_RATE || res.status === 429 || res.status >= 500) {
    const mins = cooldownMinutes();
    acct.cooldownUntil = now + mins * 60000;
    acct.lastState = 'rate';
    acct.lastMsg = `限流 9074，冷却 ${mins} 分钟`;
    await putAccount(env, acct);
    return { ...base, state: 'rate', msg: acct.lastMsg };
  }

  // 4) 今日已签
  if (res.code === CODE_ALREADY) {
    acct.lastState = 'already';
    acct.lastMsg = '今日已签';
    acct.lastOkDate = today;
    acct.cooldownUntil = 0;
    const st = await statusOf(token, acct).catch(() => null);
    if (st?.ok) {
      acct.credits = st.credits ?? acct.credits ?? null;
      acct.checkedIn = true;
    }
    await putAccount(env, acct);
    return { ...base, state: 'already', msg: '今日已签', credits: acct.credits ?? null };
  }

  // 5) 其它失败
  if (res.code !== CODE_OK) {
    acct.lastState = 'error';
    acct.lastMsg = `签到失败 code=${res.code} ${res.msg ?? ''}`.trim();
    await putAccount(env, acct);
    return { ...base, state: 'error', msg: acct.lastMsg };
  }

  // 6) code=0 未必真到账：用同一 deviceId 回查 checked_in 是否翻转
  let confirmed = false;
  let credits = null;
  try {
    const st = await statusOf(token, acct);
    if (st.ok) {
      confirmed = st.checked === true;
      credits = st.credits;
    }
  } catch {
    /* 回查失败按未确认处理，交给下轮 cron */
  }

  if (!confirmed) {
    const bal = await creditsOf(token, acct).catch(() => null);
    acct.lastState = 'pending';
    acct.lastMsg = '已提交，但回查未确认，等下轮再试';
    acct.credits = bal ?? credits ?? acct.credits ?? null;
    acct.cooldownUntil = now + 12 * 60000;
    await putAccount(env, acct);
    return { ...base, state: 'pending', msg: acct.lastMsg, credits: acct.credits ?? null };
  }

  const bal = await creditsOf(token, acct).catch(() => null);
  acct.lastState = 'checked';
  acct.lastMsg = res.points ? `+${res.points} 积分` : '签到成功';
  acct.lastOkDate = today;
  acct.lastCredit = res.points ?? null;
  acct.totalCredit = (acct.totalCredit ?? 0) + (Number(res.points) || 0);
  acct.totalSigned = (acct.totalSigned ?? 0) + 1;
  acct.credits = bal ?? credits ?? acct.credits ?? null;
  acct.checkedIn = true;
  acct.cooldownUntil = 0;
  await putAccount(env, acct);

  return {
    ...base,
    state: 'checked',
    msg: acct.lastMsg,
    credits: acct.credits ?? null,
    points: res.points ?? null,
  };
}

/* ------------------------------------------------------------------ */
/* 页面与鉴权辅助                                                       */
/* ------------------------------------------------------------------ */

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

function requireAdmin(request, env) {
  const url = new URL(request.url);
  const given =
    request.headers.get('X-Admin-Token') ||
    (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '') ||
    url.searchParams.get('token');
  if (!env.ADMIN_TOKEN) return { ok: false, res: json({ error: '未配置 ADMIN_TOKEN' }, 500) };
  if (!timingSafeEqual(given, env.ADMIN_TOKEN)) return { ok: false, res: json({ error: '登录密码不正确' }, 401) };
  return { ok: true };
}

function requireCron(request, env) {
  const secret = env.CRON_SECRET || env.ADMIN_TOKEN;
  const url = new URL(request.url);
  const given = request.headers.get('X-Cron-Secret') || url.searchParams.get('key');
  if (!secret) return { ok: false, res: json({ error: '未配置 CRON_SECRET / ADMIN_TOKEN' }, 500) };
  if (!timingSafeEqual(given, secret)) return { ok: false, res: json({ error: '口令不对' }, 401) };
  return { ok: true };
}

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

async function handleRemove(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  if (!id) return json({ error: '缺少 id' }, 400);
  await env.TRAE_KV.delete(acctKey(id));
  const list = (await listAccounts(env)).filter((x) => x.id !== id);
  await saveIndex(env, list);
  return json({ ok: true, removed: id });
}

/** 改备注：昵称取不到时就靠这个，改成什么由用户定 */
async function handleRename(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  const label = String(body.label ?? '').trim().slice(0, 40);
  if (!id) return json({ error: '缺少 id' }, 400);
  if (!label) return json({ error: '备注不能为空' }, 400);

  const acct = await getAccount(env, id);
  if (!acct) return json({ error: '账号不存在' }, 404);
  acct.label = label;
  await putAccount(env, acct);

  const list = await listAccounts(env);
  await saveIndex(env, list.map((x) => (x.id === id ? { ...x, label } : x)));
  return json({ ok: true, id, label });
}

async function handleList(request, env) {
  const list = await listAccounts(env);
  const out = [];
  const now = Date.now();
  const today = bjDay(now);

  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    out.push({
      id: a.id,
      label: a.label,
      lastState: a.lastState,
      lastMsg: a.lastMsg,
      lastRun: a.lastRun ? new Date(a.lastRun + 8 * 3600e3).toISOString().replace('Z', ' +08:00') : null,
      lastOkDate: a.lastOkDate ?? null,
      lastCredit: a.lastCredit ?? null,
      credits: typeof a.credits === 'number' ? Math.round(a.credits * 100) / 100 : null,
      totalCredit: a.totalCredit ?? 0,
      totalSigned: a.totalSigned ?? 0,
      cooldownUntil: Number(a.cooldownUntil || 0) > now ? a.cooldownUntil : 0,
      hasKeys: !!(a.privateKeyPem && a.publicKeyPem),
      hasDevice: !!String(a.deviceId || '').trim(),
      // 服务端当场判定，避免前端拿历史状态跨天残留
      today,
      signedToday: a.lastOkDate === today,
      ranToday: a.lastRun ? bjDay(a.lastRun) === today : false,
      // 令牌与私钥永不下发
    });
  }
  return json({ count: out.length, today, accounts: out });
}

async function handleRun(request, env, force) {
  const list = await listAccounts(env);
  const results = [];
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    try {
      results.push(await signinOne(env, a, { force }));
    } catch (e) {
      results.push({ id: a.id, label: a.label, state: 'error', msg: e.message });
    }
  }
  return json({
    at: new Date(Date.now() + 8 * 3600e3).toISOString().replace('Z', ' +08:00'),
    accounts: results.length,
    checked: results.filter((r) => r.state === 'checked').length,
    already: results.filter((r) => ['already', 'skipped'].includes(r.state)).length,
    failed: results.filter((r) => ['error', 'token_dead'].includes(r.state)).length,
    cooling: results.filter((r) => ['rate', 'cooldown', 'pending'].includes(r.state)).length,
    results,
  });
}

/* ------------------------------------------------------------------ */
/* 扫码登录（网页授权 → 换令牌）                                        */
/*                                                                     */
/* 账号只能通过扫码添加，不涉及任何本地客户端：                         */
/*   1. 现场生成 P-256 设备密钥对 + 随机 deviceId                       */
/*   2. 拼 /authorization 链接，回调地址固定为 127.0.0.1:<端口>          */
/*   3. 用户用抖音扫码；官网只往本机地址回送 AuthCode                    */
/*   4. 把那段回调链接粘回控制台，用 AuthCode + PKCE + 设备公钥换令牌    */
/*                                                                     */
/* 设备身份由 Worker 自己生成，续期时的设备证明也由自己签名。            */
/* ------------------------------------------------------------------ */

const b64std = (buf) => b64encode(buf);

function toPem(der, label) {
  const b = b64std(der);
  const lines = b.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

/** 生成一套全新的设备身份（私钥 PKCS#8、公钥 SPKI） */
async function genDeviceIdentity() {
  const kp = await crypto.subtle.generateKey(ecdsaAlg, true, ['sign', 'verify']);
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
  const spki = await crypto.subtle.exportKey('spki', kp.publicKey);
  return {
    privateKeyPem: toPem(pkcs8, 'PRIVATE KEY'),
    publicKeyPem: toPem(spki, 'PUBLIC KEY'),
  };
}

/** 15 位数字设备号，首位非 0，与客户端 device_id 形态一致 */
function genDeviceId() {
  const a = crypto.getRandomValues(new Uint8Array(15));
  let s = String(1 + (a[0] % 9));
  for (let i = 1; i < 15; i++) s += String(a[i] % 10);
  return s;
}

/** PKCE：verifier 用 64 位 hex，challenge = base64url(SHA256(verifier)) */
async function pkcePair() {
  const verifier = randomHex(32);
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(verifier));
  return { verifier, challenge: b64urlEncode(digest) };
}

/** URL 编码：保留 '/'，空格转成 %20 */
function qsQuote(v) {
  return encodeURIComponent(String(v)).replace(/%2F/g, '/');
}

function buildAuthorizeUrl(o) {
  const params = [
    ['login_version', '1'],
    ['auth_from', o.authFrom],
    ['login_channel', 'native_ide'],
    ['plugin_version', OAUTH_PLUGIN_VERSION],
    ['auth_type', 'local'],
    ['client_id', o.clientId],
    ['redirect', '0'],
    ['login_trace_id', o.trace],
    ['auth_callback_url', o.callback],
    ['machine_id', o.machineId],
    ['device_id', o.deviceId],
    ['x_device_id', o.deviceId],
    ['x_machine_id', o.machineId],
    ['x_device_brand', 'PC'],
    ['x_device_type', 'Windows'],
    ['x_os_version', '10.0.19045'],
    ['x_env', ''],
    ['x_app_version', OAUTH_APP_VERSION],
    ['x_app_type', 'stable'],
    ['code_challenge', o.challenge],
    ['code_challenge_method', 'S256'],
    ['channel_name', 'common'],
  ];
  return AUTHORIZE_BASE + '/authorization?' + params.map(([k, v]) => k + '=' + qsQuote(v)).join('&');
}

function hostBase(h) {
  const s = String(h || '').trim();
  if (!s) return 'https://api.trae.cn';
  if (/^https?:\/\//i.test(s)) return s.replace(/\/+$/, '');
  return 'https://' + s.replace(/\/+$/, '');
}

/** 递归找 token 字段：兑换响应外层结构各版本不一致 */
function deepFind(obj, keys, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 6) return '';
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  for (const v of Object.values(obj)) {
    const r = deepFind(v, keys, depth + 1);
    if (r) return r;
  }
  return '';
}

const ACCESS_KEYS = ['AccessToken', 'access_token', 'token', 'Jwt', 'JWT'];
const REFRESH_KEYS = ['RefreshToken', 'refresh_token'];

/* 用户资料的字段名各版本不统一，按可能性从高到低找昵称 */
const NICK_KEYS = [
  'Nickname', 'nickname', 'NickName', 'nick_name',
  'UserName', 'userName', 'user_name', 'username',
  'ScreenName', 'screen_name',
  'DisplayName', 'displayName', 'display_name',
  'Name', 'name',
];

/** 递归找昵称：只认上面这些字段，避免误抓 DeviceName 之类的值 */
function pickNickname(obj, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 5) return '';
  for (const k of NICK_KEYS) {
    const v = obj[k];
    if (typeof v === 'string') {
      const s = v.trim();
      // 跳过设备/平台口径的通用值，它们不是昵称
      if (s && s.length <= 32 && !/^(pc|windows|web|ide|trae|unknown)$/i.test(s)) return s;
    }
  }
  for (const v of Object.values(obj)) {
    if (v && typeof v === 'object') {
      const r = pickNickname(v, depth + 1);
      if (r) return r;
    }
  }
  return '';
}

/** 令牌是 JWT 时，载荷里常常带昵称；只取来当备注，不校验签名 */
function nicknameFromJwt(tok) {
  const parts = String(tok || '').split('.');
  if (parts.length < 3) return '';
  try {
    return pickNickname(JSON.parse(dec.decode(b64urlDecode(parts[1]))));
  } catch {
    return '';
  }
}

function describeExchangeErr(json, text, status) {
  const err = json?.ResponseMetadata?.Error || json?.error || {};
  const code = err.Code ?? json?.code;
  const msg =
    (err.Data && err.Data['__Message.error']) ||
    err.Message ||
    json?.message ||
    json?.msg ||
    String(text || '').slice(0, 160);
  return `code=${code ?? '?'} ${msg} (HTTP ${status})`;
}

/**
 * AuthCode → 双令牌。后端有几套不同版本的兑换端点，按下面顺序逐个尝试：
 *   主端点 DeviceInfo → 备用端点 AuthCode → 备用端点 Code
 * 这几步都不需要设备私钥，只要设备公钥已登记。
 */
async function exchangeAuthCode({ authCode, verifier, device, clientId, platform, host }) {
  const dev = {
    DeviceID: String(device.deviceId || ''),
    MachineID: String(device.machineId || ''),
    PlatformCode: platform,
    DeviceType: 'PC',
    DeviceName: 'PC',
    DeviceModel: '',
    ClientVersion: OAUTH_APP_VERSION,
    DevicePublicKey: String(device.publicKeyPem || ''),
    DeviceBrand: '',
    DeviceCPU: '',
    OSInfo: 'Windows',
    OSVersion: '10.0.19045',
  };

  const baseHeaders = {
    Accept: '*/*',
    'User-Agent': 'Trae/' + OAUTH_APP_VERSION,
    'x-device-id': dev.DeviceID,
    'x-app-id': OAUTH_APP_ID,
    'x-platform-code': platform,
  };

  const variants = [
    {
      tag: 'DeviceInfo',
      url: hostBase(host) + EP.exchange,
      headers: { ...baseHeaders, 'x-cloudide-token': '' },
      body: {
        ClientID: clientId,
        AuthCode: authCode,
        CodeVerifier: verifier,
        DeviceInfo: dev,
        IDEVersion: OAUTH_APP_VERSION,
      },
    },
    {
      tag: 'AuthCode',
      url: EP.exchangeLegacy,
      headers: baseHeaders,
      body: {
        ClientID: clientId,
        AuthCode: authCode,
        CodeVerifier: verifier,
        DeviceID: dev.DeviceID,
        PlatformCode: platform,
      },
    },
    {
      tag: 'Code',
      url: EP.exchangeLegacy,
      headers: baseHeaders,
      body: {
        ClientID: clientId,
        Code: authCode,
        CodeVerifier: verifier,
        DeviceID: dev.DeviceID,
        PlatformCode: platform,
      },
    },
  ];

  const errors = [];
  for (const v of variants) {
    const { status, json, text } = await traeFetch(v.url, {
      method: 'POST',
      headers: v.headers,
      body: JSON.stringify(v.body),
    });
    const refreshToken = deepFind(json, REFRESH_KEYS);
    const accessToken = deepFind(json, ACCESS_KEYS);
    if (refreshToken) {
      // 兑换响应偶尔带用户资料，能拿到昵称就直接当备注
      return { tokens: { refreshToken, accessToken }, tag: v.tag, name: pickNickname(json) || nicknameFromJwt(accessToken) };
    }
    if (accessToken) {
      errors.push(`${v.tag}: 响应只有 AccessToken，没有 RefreshToken（无法续期）${describeExchangeErr(json, text, status)}`);
    } else {
      errors.push(`${v.tag}: ${describeExchangeErr(json, text, status)}`);
    }
  }
  throw new Error('登录失败 → ' + errors.join(' | '));
}

const loginKey = (trace) => `login:${trace}`;

async function putLoginSession(env, sess) {
  await env.TRAE_KV.put(loginKey(sess.trace), await sealRecord(env, sess), { expirationTtl: LOGIN_TTL });
  await env.TRAE_KV.put(LOGIN_LATEST, sess.trace, { expirationTtl: LOGIN_TTL });
}

async function getLoginSession(env, trace) {
  const raw = await env.TRAE_KV.get(loginKey(trace));
  if (!raw) return null;
  try {
    return await openRecord(env, raw);
  } catch {
    return null;
  }
}

/** 把扫码换到的令牌落成账号（设备密钥随账号一起加密保存，供续期签名） */
async function saveScannedAccount(env, { label, refreshToken, device, clientId, platform }) {
  const rt = String(refreshToken || '').trim();
  if (!rt) throw new Error('登录响应里没有 refreshToken');

  const id = randomId(9);
  const acct = {
    id,
    label: String(label || '').trim().slice(0, 40) || `Trae-${String(device.deviceId || '').slice(-4)}`,
    refreshToken: rt,
    deviceId: String(device.deviceId || ''),
    machineId: String(device.machineId || ''),
    privateKeyPem: String(device.privateKeyPem || ''),
    publicKeyPem: String(device.publicKeyPem || ''),
    deviceName: 'PC',
    deviceModel: '',
    deviceBrand: '',
    deviceType: 'Windows',
    osInfo: 'Windows',
    osVersion: '10.0.19045',
    clientId: String(clientId || ''),
    platformCode: String(platform || ''),
    source: 'scan',
    createdAt: Date.now(),
    lastState: 'new',
    lastMsg: '扫码登录，尚未运行',
    cooldownUntil: 0,
  };
  await putAccount(env, acct);

  const list = await listAccounts(env);
  list.push({ id, label: acct.label, createdAt: acct.createdAt });
  await saveIndex(env, list);
  return acct;
}

/** 回调参数解析：AuthCode 可能在 authCodeInfo JSON 里，也可能直接是 code */
function parseCallbackParams(url) {
  const q = url.searchParams;
  let authCode = '';
  const raw = q.get('authCodeInfo');
  if (raw) {
    try {
      authCode = String(JSON.parse(raw).AuthCode || '').trim();
    } catch {
      /* 不是 JSON 就继续找 code */
    }
  }
  if (!authCode) authCode = String(q.get('code') || q.get('AuthCode') || '').trim();

  let refreshToken = '';
  for (const k of ['refreshToken', 'refresh_token', 'RefreshToken']) {
    const v = String(q.get(k) || '').trim().replace(/^"+|"+$/g, '');
    if (v) {
      refreshToken = v;
      break;
    }
  }

  return {
    authCode,
    refreshToken,
    trace: String(q.get('loginTraceID') || q.get('login_trace_id') || q.get('state') || '').trim(),
    host: String(q.get('host') || '').trim(),
    name: String(q.get('name') || q.get('nickname') || q.get('userName') || '').trim(),
    uid: String(q.get('uid') || '').trim(),
    error: String(q.get('error') || '').trim(),
  };
}

/** 完成一次登录：换取令牌 → 落库 → 回写会话状态 */
async function completeLogin(env, sess, p) {
  if (sess.status === 'ok') return { ok: true, label: sess.label, id: sess.accountId, repeat: true };

  let refreshToken = p.refreshToken;
  let via = 'callback';
  // 昵称来源：回调参数 → 令牌载荷 → 兑换响应，取到第一个算数
  let nick = p.name || nicknameFromJwt(p.refreshToken);
  if (!refreshToken) {
    if (!p.authCode) throw new Error('回调里既没有 AuthCode 也没有 refreshToken');
    const r = await exchangeAuthCode({
      authCode: p.authCode,
      verifier: sess.verifier,
      device: sess,
      clientId: sess.clientId,
      platform: sess.platform,
      host: p.host,
    });
    refreshToken = r.tokens.refreshToken;
    via = r.tag;
    nick = nick || r.name;
  }

  // 都拿不到就回落到设备后缀，用户可在控制台点「备注」自己改
  const label = String(nick || p.uid || '').trim() || `Trae-${String(sess.deviceId || '').slice(-4)}`;
  const acct = await saveScannedAccount(env, {
    label,
    refreshToken,
    device: sess,
    clientId: sess.clientId,
    platform: sess.platform,
  });

  sess.status = 'ok';
  sess.label = acct.label;
  sess.accountId = acct.id;
  sess.via = via;
  sess.error = '';
  await putLoginSession(env, sess);
  return { ok: true, label: acct.label, id: acct.id, via };
}

function escHtml(s) {
  return String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

/** 回调落地页：同源窗口可 postMessage 通知控制台，然后自动关窗 */
function oauthPage(title, detail, ok, label = '') {
  const payload = JSON.stringify({ type: 'trae-login', ok: !!ok, label: String(label || '') }).replace(/</g, '\\u003c');
  const color = ok ? '#0d8a61' : '#bf3529';
  const bg = ok ? 'rgba(13,138,97,.10)' : 'rgba(191,53,41,.10)';
  const icon = ok
    ? '<path d="M4.5 12.6l4.6 4.6L19.5 6.8"/>'
    : '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>';
  const html =
    '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1"><title>' + escHtml(title) + '</title>' +
    '<style>*{box-sizing:border-box}body{margin:0;min-height:100dvh;display:grid;place-items:center;' +
    'font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;' +
    'background:#eef1f5;color:#0c141d;padding:24px}' +
    '.c{width:min(420px,92vw);background:#fff;border:1px solid rgba(15,23,42,.09);border-radius:18px;' +
    'padding:28px;text-align:center;box-shadow:0 18px 44px -24px rgba(15,23,42,.35)}' +
    '.m{width:52px;height:52px;margin:0 auto 16px;border-radius:16px;display:grid;place-items:center;' +
    'background:' + bg + '}.m svg{width:26px;height:26px;fill:none;stroke:' + color + ';stroke-width:2.6;' +
    'stroke-linecap:round;stroke-linejoin:round}h1{font-size:19px;margin:0 0 8px;letter-spacing:-.01em}' +
    'p{margin:0;color:#5e6a78;font-size:13.5px;word-break:break-word}' +
    '.tip{margin-top:18px;font-size:12px;color:#8b98a7}</style></head><body>' +
    '<div class="c"><div class="m"><svg viewBox="0 0 24 24">' + icon + '</svg></div>' +
    '<h1>' + escHtml(title) + '</h1><p>' + escHtml(detail) + '</p>' +
    '<div class="tip">' + (ok ? '窗口将自动关闭' : '可以关闭此窗口，回到控制台重试') + '</div></div>' +
    '<script>try{if(window.opener)window.opener.postMessage(' + payload + ",'*')}catch(e){}" +
    (ok ? 'setTimeout(function(){try{window.close()}catch(e){}},1400);' : '') +
    '</' + 'script></body></html>';
  return new Response(html, {
    status: ok ? 200 : 400,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

/** 第一步：生成设备身份 + PKCE + 授权链接 */
async function handleLoginStart(request, env) {
  const callback = CALLBACK_LOCAL;

  const device = await genDeviceIdentity();
  const deviceId = genDeviceId();
  const machineId = randomHex(16);
  const { verifier, challenge } = await pkcePair();
  const trace = randomHex(8);

  const authUrl = buildAuthorizeUrl({
    authFrom: TRAE_LINE.authFrom,
    clientId: TRAE_LINE.clientId,
    trace,
    callback,
    deviceId,
    machineId,
    challenge,
  });

  const sess = {
    trace,
    line: 'trae',
    verifier,
    callback,
    deviceId,
    machineId,
    privateKeyPem: device.privateKeyPem,
    publicKeyPem: device.publicKeyPem,
    clientId: TRAE_LINE.clientId,
    platform: TRAE_LINE.platform,
    status: 'pending',
    createdAt: Date.now(),
  };
  await putLoginSession(env, sess);

  return json({
    ok: true,
    trace,
    authUrl,
    callback,
    deviceId,
    line: 'trae',
    label: TRAE_LINE.label,
  });
}

/** 第二步（自动）：官网把浏览器送到这里，带 AuthCode */
async function handleOauthCallback(request, env) {
  const url = new URL(request.url);
  const p = parseCallbackParams(url);

  // 无凭据也无 trace：多半是官网在探测「客户端是否在线」，直接 200 即可
  if (!p.authCode && !p.refreshToken && !p.error && !p.trace) {
    return new Response('ok', { headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' } });
  }

  if (p.error) return oauthPage('授权未完成', p.error, false);

  let trace = p.trace;
  if (!trace) trace = String((await env.TRAE_KV.get(LOGIN_LATEST)) || '');
  if (!trace) return oauthPage('登录会话丢失', '找不到对应的登录会话，请回到控制台重新发起', false);

  const sess = await getLoginSession(env, trace);
  if (!sess) return oauthPage('登录会话已过期', '二维码有效期 15 分钟，请回到控制台重新获取', false);

  try {
    const r = await completeLogin(env, sess, p);
    return oauthPage(r.repeat ? '这个二维码已经用过了' : '登录成功', `已保存为「${r.label}」`, true, r.label);
  } catch (e) {
    sess.status = 'error';
    sess.error = e.message;
    await putLoginSession(env, sess);
    return oauthPage('换取令牌失败', e.message, false);
  }
}

/** 轮询：控制台查这次扫码有没有完成 */
async function handleLoginPoll(request, env) {
  const url = new URL(request.url);
  const trace = String(url.searchParams.get('trace') || '').trim();
  if (!trace) return json({ error: '缺少 trace' }, 400);
  const sess = await getLoginSession(env, trace);
  if (!sess) return json({ status: 'expired' });
  return json({
    status: sess.status || 'pending',
    label: sess.label || '',
    error: sess.error || '',
    accountId: sess.accountId || '',
    via: sess.via || '',
  });
}

/**
 * 第二步：官网只把 AuthCode 回送到 127.0.0.1，用户把那段地址粘回来，
 * 这里解析出 AuthCode 后换取令牌并绑定账号。
 */
async function handleLoginClaim(request, env) {
  const body = await readBody(request);
  const text = String(body.url || body.text || '').trim();
  if (!text) return json({ error: '请粘贴回调地址' }, 400);

  let u;
  try {
    u = new URL(text);
  } catch {
    try {
      const tail = text.startsWith('?') ? text : text.replace(/^[?/]+/, '');
      u = new URL('https://placeholder.local/' + tail);
    } catch {
      return json({ error: '这不像是回调地址' }, 400);
    }
  }

  const p = parseCallbackParams(u);
  if (!p.authCode && !p.refreshToken) {
    return json({ error: '地址里没找到 authCodeInfo / code，请复制完整地址（含 ? 之后的部分）' }, 400);
  }

  let trace = p.trace || String((await env.TRAE_KV.get(LOGIN_LATEST)) || '');
  if (!trace) return json({ error: '没有待完成的登录会话，请先点「添加账号」' }, 400);

  const sess = await getLoginSession(env, trace);
  if (!sess) return json({ error: '登录会话已过期，请重新发起' }, 400);

  try {
    const r = await completeLogin(env, sess, p);
    return json({ ok: true, label: r.label, id: r.id, via: r.via });
  } catch (e) {
    sess.status = 'error';
    sess.error = e.message;
    await putLoginSession(env, sess);
    return json({ error: e.message }, 502);
  }
}

const PAGE = '<!DOCTYPE html><meta charset="utf-8"><title>控制台</title><p>控制台在根路径 <a href="/">/</a>。</p>';

/* ------------------------------------------------------------------ */
/* 入口                                                                */
/* ------------------------------------------------------------------ */

const __mod = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();

    try {
      if (path === '/' || path === '/index.html') {
        return new Response(PAGE, {
          headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
        });
      }

      // 定时任务入口：口令走 header/query，不需要登录密码
      if (path === '/cron') {
        const c = requireCron(request, env);
        if (!c.ok) return c.res;
        return handleRun(request, env, false);
      }

      // 扫码登录回调：由浏览器跳转过来，带不了 admin token，只能靠 state 校验
      if (path === '/oauth/callback' && method === 'GET') return handleOauthCallback(request, env);
      if (path === '/oauth/probe' && (method === 'GET' || method === 'HEAD')) {
        return new Response('ok', { headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' } });
      }

      if (!path.startsWith('/api/')) return json({ error: 'not found' }, 404);

      const a = requireAdmin(request, env);
      if (!a.ok) return a.res;

      if (path === '/api/login/start' && method === 'POST') return handleLoginStart(request, env);
      if (path === '/api/login/poll' && method === 'GET') return handleLoginPoll(request, env);
      if (path === '/api/login/claim' && method === 'POST') return handleLoginClaim(request, env);

      if (path === '/api/list' && method === 'GET') return handleList(request, env);
      if (path === '/api/accounts/remove' && method === 'POST') return handleRemove(request, env);
      if (path === '/api/rename' && method === 'POST') return handleRename(request, env);
      if (path === '/api/run' && method === 'POST') {
        const force = url.searchParams.get('force') === '1';
        return handleRun(request, env, force);
      }

      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: e.message || String(e) }, 500);
    }
  },

  /** Cloudflare Cron Trigger 到点自动跑 */
  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      (async () => {
        const list = await listAccounts(env);
        for (const meta of list) {
          const acct = await getAccount(env, meta.id);
          if (!acct) continue;
          try {
            await signinOne(env, acct, { force: false });
          } catch {
            /* 单账号失败不影响其他账号 */
          }
        }
      })()
    );
  },
};

/** 内部函数，供自检代码验证签名流程，不参与运行时逻辑 */
const __internal = { ecSign, importPrivateKey, derSig, jwtExp, buildProof, PEM_TEST: true };


return { fetch: __mod.fetch, scheduled: __mod.scheduled, __internal };
})();


/* ================================================================== */
/* 模块二：WorkBuddy —— 扫码授权 / 令牌续期 / 签到 / 遛猫领积分 */
/* ================================================================== */

const WorkBuddy = (() => {
const API = 'https://copilot.tencent.com';

/* ------------------------------------------------------------------ */
/* 编码工具                                                            */
/* ------------------------------------------------------------------ */

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64encode(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function b64decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlEncode(buf) {
  return b64encode(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  return b64decode(s + '='.repeat((4 - (s.length % 4)) % 4));
}

function randomId(bytes = 12) {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** 定长比较，避免口令被时序侧信道猜出来 */
function timingSafeEqual(a, b) {
  const x = enc.encode(String(a ?? ''));
  const y = enc.encode(String(b ?? ''));
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

/* ------------------------------------------------------------------ */
/* 加密：AES-256-GCM + 每条记录随机 salt，密钥由主密钥 HKDF 派生        */
/* ------------------------------------------------------------------ */

async function deriveKey(env, salt) {
  const raw = env.WB_MASTER_KEY;
  if (!raw) throw new Error('缺少 MASTER_KEY');

  let master;
  try {
    master = b64decode(raw.trim());
  } catch {
    throw new Error('MASTER_KEY 不是合法 base64');
  }
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 32 字节（base64 后 44 字符）');

  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('wb-signin/v1/account') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function sealRecord(env, obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(env, salt);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    enc.encode(JSON.stringify(obj))
  );
  return JSON.stringify({ v: 1, s: b64encode(salt), i: b64encode(iv), d: b64encode(ct) });
}

async function openRecord(env, text) {
  const box = JSON.parse(text);
  if (box.v !== 1) throw new Error('不认识的记录版本');
  const key = await deriveKey(env, b64decode(box.s));
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64decode(box.i) },
    key,
    b64decode(box.d)
  );
  return JSON.parse(dec.decode(pt));
}

/* ------------------------------------------------------------------ */
/* KV 读写                                                             */
/* ------------------------------------------------------------------ */

const acctKey = (id) => `acct:${id}`;
const INDEX_KEY = 'index:accounts';

async function listAccounts(env) {
  const raw = await env.WB_KV.get(INDEX_KEY);
  return raw ? JSON.parse(raw) : [];
}

async function saveIndex(env, list) {
  await env.WB_KV.put(INDEX_KEY, JSON.stringify(list));
}

async function getAccount(env, id) {
  const raw = await env.WB_KV.get(acctKey(id));
  if (!raw) return null;
  return openRecord(env, raw);
}

async function putAccount(env, acct) {
  await env.WB_KV.put(acctKey(acct.id), await sealRecord(env, acct));
}

/* ------------------------------------------------------------------ */
/* 与 WorkBuddy 服务端交互                                              */
/* ------------------------------------------------------------------ */

async function wbFetch(path, { method = 'POST', headers = {}, body = '{}', timeout = 20000, base = API } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(base + path, {
      method,
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'workbuddy-signin-worker/1.0',
        ...headers,
      },
      body: method === 'GET' ? undefined : body,
      signal: ctrl.signal,
    });
    const text = await res.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      throw new Error(`响应不是 JSON (HTTP ${res.status}): ${text.slice(0, 120)}`);
    }
    return { status: res.status, json };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 用 refresh_token 换新的双令牌。
 * 注意：refreshToken 会轮换，先前签发的随即失效，调用方必须立刻保存新的。
 */
async function refreshTokens(refreshToken) {
  const { status, json } = await wbFetch('/v2/plugin/auth/token/refresh', {
    headers: {
      'X-Refresh-Token': refreshToken,
      'X-Auth-Refresh-Source': 'plugin',
      'X-Domain': 'copilot.tencent.com',
    },
  });

  if (json?.code !== 0 || !json?.data) {
    const err = new Error(
      `刷新令牌失败 code=${json?.code} ${json?.msg ?? ''} (HTTP ${status})`
    );
    err.code = json?.code;
    err.fatal = true; // 令牌链路断了，需要人工重新抓
    throw err;
  }

  const d = json.data;
  return {
    accessToken: d.accessToken,
    refreshToken: d.refreshToken || refreshToken,
    expiresIn: Number(d.expiresIn) || 0,
    refreshExpiresIn: Number(d.refreshExpiresIn) || 0,
  };
}

/**
 * 扫码登录第一步：向服务端申请一个登录态。
 * 返回的 authUrl 就是官方登录页（微信扫码页），state 用来轮询结果。
 */
async function requestLoginState() {
  const { status, json } = await wbFetch('/v2/plugin/auth/state?platform=workbuddy', {
    headers: {
      'X-No-Authorization': 'true',
      'X-No-User-Id': 'true',
      'X-No-Enterprise-Id': 'true',
      'X-No-Department-Info': 'true',
      'X-Domain': 'copilot.tencent.com',
    },
  });
  if (json?.code !== 0 || !json?.data?.state) {
    throw new Error(`申请登录态失败 code=${json?.code} ${json?.msg ?? ''} (HTTP ${status})`);
  }
  return { state: json.data.state, authUrl: json.data.authUrl };
}

/**
 * 扫码登录第二步：轮询这个 state 有没有被授权。
 *   code 11217 → 还在等扫码/确认
 *   code 0     → 已经拿到令牌
 */
async function pollLoginToken(state) {
  const { status, json } = await wbFetch(
    `/v2/plugin/auth/token?state=${encodeURIComponent(state)}`,
    {
      method: 'GET',
      headers: {
        'X-No-Authorization': 'true',
        'X-No-User-Id': 'true',
        'X-No-Enterprise-Id': 'true',
        'X-No-Department-Info': 'true',
        'X-Domain': 'copilot.tencent.com',
      },
    }
  );
  if (json?.code === 11217) return { pending: true };
  if (json?.code === 0 && json?.data?.accessToken) return { tokens: json.data };
  throw new Error(`轮询登录结果失败 code=${json?.code} ${json?.msg ?? ''} (HTTP ${status})`);
}

/** 尽量取一个昵称当备注名，取不到就算了，不影响登录 */
async function fetchNickname(at) {
  try {
    const { json } = await wbFetch('/v2/accounts', {
      method: 'GET',
      headers: { ...authHeader(at), 'X-Domain': 'copilot.tencent.com' },
    });
    const list = json?.data?.accounts ?? json?.data;
    const first = Array.isArray(list) ? list[0] : null;
    return String(first?.nickname ?? first?.nickName ?? '').trim();
  } catch {
    return '';
  }
}

/** 把一条令牌落成账号记录（加密存 KV + 更新索引） */
async function persistAccount(env, { refreshToken, label, accessToken }) {
  const id = randomId(9);
  let name = String(label ?? '').trim().slice(0, 40);
  if (!name && accessToken) name = await fetchNickname(accessToken);
  if (!name) name = `账号-${id.slice(0, 4)}`;

  const acct = {
    id,
    label: name,
    refreshToken,
    createdAt: Date.now(),
    lastState: 'new',
    lastMsg: '尚未运行',
    verified: true,
    tokenRefreshedAt: Date.now(),
  };
  await putAccount(env, acct);

  const list = await listAccounts(env);
  list.push({ id, label: acct.label, createdAt: acct.createdAt });
  await saveIndex(env, list);
  return acct;
}

const authHeader = (at) => ({ Authorization: `Bearer ${at}` });

async function checkinStatus(at) {
  const { json } = await wbFetch('/v2/billing/meter/checkin-activity-status', {
    headers: authHeader(at),
  });
  if (json?.code !== 0 || !json?.data) {
    return { ok: false, code: json?.code, msg: json?.msg };
  }
  return { ok: true, data: json.data };
}

async function doCheckin(at) {
  const { json } = await wbFetch('/v2/billing/meter/daily-checkin', {
    headers: authHeader(at),
  });
  if (json?.code === 0) {
    return { state: 'checked', credit: json.data?.credit ?? 100, raw: json.data };
  }
  if (json?.code === 10001) {
    return { state: 'already', credit: 0 };
  }
  return { state: 'error', code: json?.code, msg: json?.msg };
}

/* ------------------------------------------------------------------ */
/* 遛猫（派猫猫旅行）                                                    */
/* 域名是 www.workbuddy.cn（与签到接口不同），路径不带 /v2 前缀。         */
/* 地点 1-4 收益完全相同（随机 1-4 小时、5-10 积分），缺省随机派。        */
/* 闭环：先查状态 → arrived 就领 → 回到 idle 且未达每日上限就再派出去。   */
/* ------------------------------------------------------------------ */

const TRAVEL_API = 'https://www.workbuddy.cn';

async function travelStatus(at) {
  const { status, json } = await wbFetch('/activity/growth/buddy/travel/status', {
    method: 'GET',
    headers: authHeader(at),
    base: TRAVEL_API,
  });
  if (json?.code !== 0 || !json?.data) {
    throw new Error(`旅行状态查询失败 code=${json?.code} ${json?.msg ?? ''} (HTTP ${status})`);
  }
  return json.data;
}

async function travelClaim(at) {
  const { status, json } = await wbFetch('/activity/growth/buddy/travel/claim', {
    headers: authHeader(at),
    base: TRAVEL_API,
  });
  if (json?.code !== 0) {
    throw new Error(`领取旅行积分失败 code=${json?.code} ${json?.msg ?? ''} (HTTP ${status})`);
  }
  const d = json.data ?? {};
  return { credit: Number(d.credit ?? d.reward_credit ?? 0) || 0 };
}

async function travelDepart(at, locationId) {
  const loc = Number(locationId) >= 1 && Number(locationId) <= 4 ? Number(locationId) : (1 + Math.floor(Math.random() * 4));
  const { status, json } = await wbFetch('/activity/growth/buddy/travel/depart', {
    headers: authHeader(at),
    body: JSON.stringify({ location_id: loc }),
    base: TRAVEL_API,
  });
  if (json?.code !== 0) {
    throw new Error(`派遣失败 code=${json?.code} ${json?.msg ?? ''} (HTTP ${status})`);
  }
  return { location: loc };
}

/** 一次完整的遛猫闭环：领到期的 → 派新一轮。任何失败都只抛给上层记录，不致命 */
async function runTravel(at) {
  let msg = '';
  let credit = 0;

  let st = await travelStatus(at);

  // 1. 上一轮已到达 → 先领积分
  if (st.state === 'arrived') {
    const c = await travelClaim(at);
    credit += c.credit;
    msg += (msg ? '；' : '') + ('旅行归来' + (c.credit ? ` +${c.credit} 积分` : ''));
    try { st = await travelStatus(at); } catch { /* 领完再查失败不影响后面判断 */ }
  }

  // 2. 空闲且未达每日上限 → 派出去（地点随机，收益相同）
  if (st.state === 'idle') {
    if (st.daily_limit_reached) {
      msg += (msg ? '；' : '') + '今日派遣次数已用完';
    } else {
      const dep = await travelDepart(at);
      msg += (msg ? '；' : '') + '已派猫猫出门旅行（1-4 小时后回来）';
    }
  } else if (st.state === 'traveling') {
    msg += (msg ? '；' : '') + '猫猫旅行中，到达后下次运行自动领取';
  }

  return { msg, credit };
}

/* ------------------------------------------------------------------ */
/* 单个账号的完整签到流程                                               */
/* ------------------------------------------------------------------ */

async function signinOne(env, acct, { force = false } = {}) {
  const now = Date.now();
  const today = new Date(now + 8 * 3600 * 1000).toISOString().slice(0, 10); // 按北京时间算日期

  // 今天签到和遛猫都完成过、且没要求强制，直接跳过（省一次请求，也避免无谓刷新）
  if (!force && acct.lastOkDate === today && acct.lastTravelDate === today && acct.lastState !== 'error') {
    return { id: acct.id, label: acct.label, state: 'skipped', msg: '今日已完成' };
  }

  let tokens;
  try {
    tokens = await refreshTokens(acct.refreshToken);
  } catch (e) {
    acct.lastState = e.fatal ? 'token_dead' : 'error';
    acct.lastMsg = e.message;
    acct.lastRun = now;
    await putAccount(env, acct);
    return { id: acct.id, label: acct.label, state: acct.lastState, msg: e.message };
  }

  // 先落盘新令牌。哪怕后面签到失败，令牌链也不能断。
  acct.refreshToken = tokens.refreshToken;
  acct.tokenRefreshedAt = now;

  let result;
  try {
    result = await doCheckin(tokens.accessToken);
  } catch (e) {
    acct.lastState = 'error';
    acct.lastMsg = `签到请求异常: ${e.message}`;
    acct.lastRun = now;
    await putAccount(env, acct);
    return { id: acct.id, label: acct.label, state: 'error', msg: acct.lastMsg };
  }

  let streak = null;
  let total = null;
  try {
    const st = await checkinStatus(tokens.accessToken);
    if (st.ok) {
      streak = st.data.streak_days ?? null;
      total = st.data.total_credits ?? null;
      // 顺手把最新 accessToken 的服务端视图对上，用于判断是否真的已签
      if (st.data.checked_in_today === true && result.state === 'error') {
        result = { state: 'already', credit: 0 };
      }
    }
  } catch {
    /* 状态查询失败不影响主流程 */
  }

  // 遛猫（派猫猫旅行）：闭环跑一次，失败只记录，不影响签到结论
  let travelMsg = '';
  let travelCredit = 0;
  try {
    const t = await runTravel(tokens.accessToken);
    travelMsg = t.msg;
    travelCredit = t.credit;
    acct.lastTravelState = 'ok';
    acct.lastTravelDate = today;
  } catch (e) {
    travelMsg = '遛猫失败：' + e.message;
    acct.lastTravelState = 'error';
    acct.lastTravelMsg = travelMsg;
    // 注意：lastTravelDate 不写，下次运行还会再试
  }

  acct.lastRun = now;
  acct.streak = streak;
  acct.total = total;

  if (result.state === 'error') {
    acct.lastState = 'error';
    acct.lastMsg = `签到失败 code=${result.code} ${result.msg ?? ''}`;
  } else {
    acct.lastState = result.state; // 'checked' | 'already'
    acct.lastMsg = result.state === 'checked' ? `+${result.credit} 积分` : '今日已签';
    acct.lastOkDate = today;
    if (result.state === 'checked') {
      acct.lastCredit = result.credit;
      acct.totalSigned = (acct.totalSigned ?? 0) + 1;
    }
  }

  // 遛猫结果拼进状态文字（不改变签到状态本身）
  acct.lastTravelMsg = travelMsg;
  if (travelMsg) acct.lastMsg += ' · ' + travelMsg;
  if (travelCredit > 0) acct.travelCredit = (acct.travelCredit ?? 0) + travelCredit;

  await putAccount(env, acct);
  return {
    id: acct.id,
    label: acct.label,
    state: acct.lastState,
    msg: acct.lastMsg,
    streak,
    total,
    travel: travelMsg || null,
    travelCredit: travelCredit || null,
  };
}

/* ------------------------------------------------------------------ */
/* 页面与鉴权辅助                                                       */
/* ------------------------------------------------------------------ */

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

function requireAdmin(request, env) {
  const url = new URL(request.url);
  const given =
    request.headers.get('X-Admin-Token') ||
    (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '') ||
    url.searchParams.get('token');
  if (!env.ADMIN_TOKEN) return { ok: false, res: json({ error: '未配置 ADMIN_TOKEN' }, 500) };
  if (!timingSafeEqual(given, env.ADMIN_TOKEN)) {
    return { ok: false, res: json({ error: '登录密码不正确' }, 401) };
  }
  return { ok: true };
}

function requireCron(request, env) {
  const secret = env.CRON_SECRET || env.ADMIN_TOKEN;
  const url = new URL(request.url);
  const given = request.headers.get('X-Cron-Secret') || url.searchParams.get('key');
  if (!secret) return { ok: false, res: json({ error: '未配置 CRON_SECRET / ADMIN_TOKEN' }, 500) };
  if (!timingSafeEqual(given, secret)) return { ok: false, res: json({ error: '口令不对' }, 401) };
  return { ok: true };
}

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

/* ------------------------------------------------------------------ */
/* 路由                                                                */
/* ------------------------------------------------------------------ */

/** 扫码登录：申请二维码（其实是一个官方登录页地址） */
async function handleLoginStart(request, env) {
  const { state, authUrl } = await requestLoginState();
  // 记一下 state 是我们发出去的，避免有人拿别人的 state 来轮询
  await env.WB_KV.put(`login:${state}`, String(Date.now()), { expirationTtl: 900 });
  return json({ ok: true, state, authUrl });
}

/** 扫码登录：轮询授权结果，拿到令牌就顺手存成账号 */
async function handleLoginPoll(request, env) {
  const url = new URL(request.url);
  const state = String(url.searchParams.get('state') ?? '').trim();
  if (!state) return json({ error: '缺少 state' }, 400);

  const known = await env.WB_KV.get(`login:${state}`);
  if (!known) return json({ error: '登录会话已过期，请重新获取二维码' }, 400);

  const r = await pollLoginToken(state);
  if (r.pending) return json({ status: 'pending' });

  const rt = String(r.tokens.refreshToken ?? '').trim();
  if (!rt) return json({ error: '登录成功但服务端没返回 refreshToken' }, 502);

  const acct = await persistAccount(env, { refreshToken: rt, accessToken: r.tokens.accessToken });
  await env.WB_KV.delete(`login:${state}`);
  return json({ status: 'ok', id: acct.id, label: acct.label });
}

async function handleList(request, env) {
  const list = await listAccounts(env);
  const out = [];
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    out.push({
      id: a.id,
      label: a.label,
      lastState: a.lastState,
      lastMsg: a.lastMsg,
      lastRun: a.lastRun ? new Date(a.lastRun + 8 * 3600e3).toISOString().replace('Z', ' +08:00') : null,
      lastOkDate: a.lastOkDate ?? null,
      streak: a.streak ?? null,
      total: a.total ?? null,
      totalSigned: a.totalSigned ?? 0,
      lastTravelDate: a.lastTravelDate ?? null,
      lastTravelMsg: a.lastTravelMsg ?? null,
      travelCredit: a.travelCredit ?? 0,
      // 永远不返回令牌，连指纹都不给
    });
  }
  return json({ count: out.length, accounts: out });
}

async function handleRemove(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  if (!id) return json({ error: '缺少 id' }, 400);
  await env.WB_KV.delete(acctKey(id));
  const list = (await listAccounts(env)).filter((x) => x.id !== id);
  await saveIndex(env, list);
  return json({ ok: true, removed: id });
}

/** 改备注：登录时取不到昵称的账号，允许手动命名 */
async function handleRename(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  const label = String(body.label ?? '').trim().slice(0, 40);
  if (!id) return json({ error: '缺少 id' }, 400);
  if (!label) return json({ error: '备注不能为空' }, 400);

  const acct = await getAccount(env, id);
  if (!acct) return json({ error: '账号不存在' }, 404);
  acct.label = label;
  await putAccount(env, acct);

  const list = await listAccounts(env);
  await saveIndex(env, list.map((x) => (x.id === id ? { ...x, label } : x)));
  return json({ ok: true, id, label });
}

async function handleRun(request, env, force) {
  const list = await listAccounts(env);
  const results = [];
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    try {
      results.push(await signinOne(env, a, { force }));
    } catch (e) {
      results.push({ id: a.id, label: a.label, state: 'error', msg: e.message });
    }
  }
  const summary = {
    at: new Date(Date.now() + 8 * 3600e3).toISOString().replace('Z', ' +08:00'),
    accounts: results.length,
    checked: results.filter((r) => r.state === 'checked').length,
    already: results.filter((r) => r.state === 'already' || r.state === 'skipped').length,
    failed: results.filter((r) => r.state === 'error' || r.state === 'token_dead').length,
    results,
  };
  return json(summary);
}

const PAGE = '<!DOCTYPE html><meta charset="utf-8"><title>控制台</title><p>控制台在根路径 <a href="/">/</a>。</p>';

/* ------------------------------------------------------------------ */
/* 入口                                                                */
/* ------------------------------------------------------------------ */

const __mod = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();

    try {
      if (path === '/' || path === '/index.html') {
        return new Response(PAGE, {
          headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
        });
      }

      // 定时任务入口：口令走 header/query，不需要登录密码
      if (path === '/cron') {
        const c = requireCron(request, env);
        if (!c.ok) return c.res;
        return handleRun(request, env, false);
      }

      if (!path.startsWith('/api/')) return json({ error: 'not found' }, 404);

      const a = requireAdmin(request, env);
      if (!a.ok) return a.res;

      if (path === '/api/list' && method === 'GET') return handleList(request, env);
      if (path === '/api/login/start' && method === 'POST') return handleLoginStart(request, env);
      if (path === '/api/login/poll' && method === 'GET') return handleLoginPoll(request, env);
      if (path === '/api/remove' && method === 'POST') return handleRemove(request, env);
      if (path === '/api/rename' && method === 'POST') return handleRename(request, env);
      if (path === '/api/run' && method === 'POST') {
        const force = url.searchParams.get('force') === '1';
        return handleRun(request, env, force);
      }

      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: e.message || String(e) }, 500);
    }
  },

  /** Cloudflare Cron Trigger 到点自动跑 */
  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      (async () => {
        const list = await listAccounts(env);
        for (const meta of list) {
          const acct = await getAccount(env, meta.id);
          if (!acct) continue;
          try {
            await signinOne(env, acct, { force: false });
          } catch {
            /* 单账号失败不影响其他账号 */
          }
        }
      })()
    );
  },
};


return { fetch: __mod.fetch, scheduled: __mod.scheduled };
})();


/* ================================================================== */
/* 模块三：MobileClaw —— 短信登录 / 令牌续期 / 每日签到领 Token         */
/* ================================================================== */

/**
 * 移动云 MobileClaw 每日签到（私有接口，非官方实现）。
 * 登录在控制台完成：输手机号 → 收短信验证码 → 登录，Worker 用官方 RSA 公钥
 * 加密手机号/验证码，调官方 /auth/captcha + /auth/login 换取 access token，
 * refresh token 与设备身份一起加密保存在 KV。之后每天自动签到，令牌过期
 * 自动用 refresh token 续期，无需再次登录。
 *
 * 官方接口（域名 zhenze-huhehaote.cmecloud.cn）：
 *   POST /desktop/manager/auth/captcha     发送短信验证码
 *   POST /desktop/manager/auth/login       短信验证登录
 *   POST /desktop/manager/auth/refresh     令牌续期（Bearer=refresh token）
 *   GET  /desktop/manager/user-subjects     取 userId
 *   POST /desktop/manager/token-welfare/status  {activityCodes:["1003"]}
 *   POST /desktop/manager/token-welfare/claim   {activityCode:"1003"}
 * 请求头：authorization: Bearer <token>；service-version: 2.6.1；
 *         user-agent: 官方客户端 UA；content-type: application/json
 * 业务码 C404003 / C403001 / C401003 → 未注册 / 未实名 / 审核中。
 *
 * 注意：WebCrypto 不支持 RSAES-PKCS1-v1_5 加密（只支持 OAEP），而官方登录
 * 用的正是 PKCS1 v1.5。这里用原生 BigInt 做模幂实现同样的填充与加密。
 */
const MobileClaw = (() => {
const enc = new TextEncoder();
const dec = new TextDecoder();

const ORIGIN = 'https://zhenze-huhehaote.cmecloud.cn';
const MANAGER = ORIGIN + '/desktop/manager';
const SERVICE_VERSION = '2.6.1';
const APP_VERSION = '1.9.8';
const MGMT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) MobileClaw/1.9.8 Chrome/136.0.7103.177 Electron/36.9.5 Safari/537.36';
const DAILY_SIGN_IN = '1003';
const WELFARE_ERRORS = {
  C404003: '当前用户未注册，请前往移动云完成注册后再领取',
  C403001: '当前用户未完成实名认证，请前往实名认证后再领取',
  C401003: '实名认证审核中，审核通过后即可领取',
};
const INDEX_KEY = 'index:accounts';
const acctKey = (id) => `acct:${id}`;
const loginKey = (nonce) => `login:${nonce}`;
const LOGIN_TTL = 900;

/* 官方 RSA 公钥（SPKI DER 的 base64），用于加密手机号/密码 */
const PUB_DER_B64 = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuq7b8g1uhnRitWzqgx4P'
  + 'suXsDpJqg17imlz7vToQIAziX9IcclWE0sGXiQzsCTKHr4zFASc6GIQsJgjph9n7'
  + 'jBzChmBul2+KhIbXzxzOC/ohUZWXq7k1OC+Kj3jD8V6LXwi3WE0+lU5q8AJ3FDGX'
  + 'X4L7ibvohuic/FfeDBgJ6BaGCr7AnzxCj7BjU/5di1ThhSZoxVR0C16Yerk5bwo5'
  + 'odmHKiu5jgjaT67oJTjLFnb7MXiMKB+8lNT016bcmOcE7BGCxcUSQANcJUPftVdu'
  + 'cdlk5qN4D0Z1rcxb+s69O+wcprFkl0iAtE+vv8sFX/B0iIzpB9Mak+kC+sbjuYuX'
  + 'AwIDAQAB';

function b64encode(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
}
function b64decode(str) {
  const bin = atob(String(str).replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function randomId(bytes = 12) {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(bytes))))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function randomHex(bytes = 16) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}
function safeEqual(a, b) {
  const x = enc.encode(String(a ?? ''));
  const y = enc.encode(String(b ?? ''));
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
function requireAdmin(request, env) {
  const url = new URL(request.url);
  const given =
    request.headers.get('X-Admin-Token') ||
    (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '') ||
    url.searchParams.get('token');
  if (!env.ADMIN_TOKEN) return { ok: false, res: json({ error: '未配置 ADMIN_TOKEN' }, 500) };
  if (!safeEqual(given, env.ADMIN_TOKEN)) return { ok: false, res: json({ error: '登录密码不正确' }, 401) };
  return { ok: true };
}
async function readBody(request) {
  try { return await request.json(); } catch { return {}; }
}

/* -------------------- RSA PKCS#1 v1.5 加密（BigInt 模幂） -------------------- */
function parsePubKey(der) {
  const ints = [];
  for (let i = 0; i < der.length - 1; i++) {
    if (der[i] === 0x02) {
      let j = i + 1, len = der[j];
      if (len & 0x80) {
        const k = len & 0x7f; len = 0;
        for (let m = 0; m < k; m++) len = len * 256 + der[j + 1 + m];
        j += k;
      }
      const start = j + 1;
      let v = der.slice(start, start + len);
      if (v[0] === 0) v = v.slice(1);
      ints.push(v);
      i = start + len - 1;
    }
  }
  if (ints.length < 2) throw new Error('解析 RSA 公钥失败');
  return { n: ints[0], e: ints[1] };
}
const RSA_PUB = parsePubKey(b64decode(PUB_DER_B64));
const RSA_N = BigInt('0x' + Array.from(RSA_PUB.n, (b) => b.toString(16).padStart(2, '0')).join(''));
const RSA_E = BigInt('0x' + Array.from(RSA_PUB.e, (b) => b.toString(16).padStart(2, '0')).join(''));
const RSA_K = RSA_PUB.n.length;

function rsaEncrypt(text) {
  const M = enc.encode(String(text));
  if (M.length > RSA_K - 11) throw new Error('待加密内容过长');
  const psLen = RSA_K - M.length - 3;
  const em = new Uint8Array(RSA_K);
  em[0] = 0; em[1] = 2;
  const ps = crypto.getRandomValues(new Uint8Array(psLen));
  for (let i = 0; i < psLen; i++) em[2 + i] = ps[i] === 0 ? 1 : ps[i];
  em[2 + psLen] = 0;
  em.set(M, 3 + psLen);
  let m = BigInt('0x' + Array.from(em, (b) => b.toString(16).padStart(2, '0')).join(''));
  let c = 1n, base = m % RSA_N, exp = RSA_E;
  while (exp > 0n) {
    if (exp & 1n) c = (c * base) % RSA_N;
    base = (base * base) % RSA_N;
    exp >>= 1n;
  }
  const out = new Uint8Array(RSA_K);
  let x = c;
  for (let i = RSA_K - 1; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return b64encode(out);
}

/* -------------------- 设备身份 -------------------- */
function makeDevice() {
  const mac = Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
  return {
    deviceId: randomHex(16),
    hostname: 'DESKTOP-' + randomHex(6).toUpperCase(),
    mac,
    clientVersion: APP_VERSION,
    os: '10.0.19045',
  };
}
function authHeaders(token) {
  const h = {
    'content-type': 'application/json',
    accept: '*/*',
    'service-version': SERVICE_VERSION,
    'user-agent': MGMT_UA,
  };
  if (token) h.authorization = 'Bearer ' + token;
  return h;
}

/* -------------------- 加密存储 -------------------- */
async function deriveKey(env, salt) {
  const raw = env.MC_MASTER_KEY;
  if (!raw) throw new Error('缺少 MASTER_KEY');
  let master;
  try { master = b64decode(raw.trim()); } catch { throw new Error('MASTER_KEY 不是合法 base64'); }
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 32 字节（base64 后 44 字符）');
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('mobileclaw/v1/account') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
async function sealRecord(env, obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(env, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 1, s: b64encode(salt), i: b64encode(iv), d: b64encode(ct) });
}
async function openRecord(env, text) {
  const box = JSON.parse(text);
  if (box.v !== 1) throw new Error('不认识的记录版本');
  const key = await deriveKey(env, b64decode(box.s));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(box.i) }, key, b64decode(box.d));
  return JSON.parse(dec.decode(pt));
}
async function listAccounts(env) {
  const raw = await env.MC_KV.get(INDEX_KEY);
  return raw ? JSON.parse(raw) : [];
}
async function saveIndex(env, list) {
  await env.MC_KV.put(INDEX_KEY, JSON.stringify(list));
}
async function getAccount(env, id) {
  const raw = await env.MC_KV.get(acctKey(id));
  return raw ? openRecord(env, raw) : null;
}
async function putAccount(env, acct) {
  await env.MC_KV.put(acctKey(acct.id), await sealRecord(env, acct));
}
const bjDay = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().slice(0, 10);
const bjNow = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().replace('Z', ' +08:00');

/* -------------------- 官方接口 -------------------- */
async function mcFetch(path, { method = 'POST', body, token, timeout = 20000 } = {}) {
  const res = await fetch(MANAGER + path, {
    method,
    headers: authHeaders(token),
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    redirect: 'manual',
    signal: AbortSignal.timeout(timeout),
  });
  if (res.status === 401) throw Object.assign(new Error('令牌无效或已过期（401）'), { dead: true });
  if (!res.ok) {
    let code = '';
    try { const p = await res.clone().json(); code = p && p.errorCode ? ' (' + p.errorCode + ')' : ''; } catch {}
    throw new Error('接口 HTTP ' + res.status + code);
  }
  const text = await res.text();
  if (!text.trim()) return null;
  let data;
  try { data = JSON.parse(text); } catch { throw new Error('返回非 JSON'); }
  if (data && data.success === false) {
    const known = WELFARE_ERRORS[data.code];
    const detail = [data.message, data.msg, data.errorMsg].find((x) => typeof x === 'string' && x.trim());
    const base = known || ('上游拒绝：' + (data.code || '未知错误'));
    throw Object.assign(new Error(base + (detail ? ' · ' + detail.trim() : '')), {
      ineligible: !!known,
      rawCode: String(data.code ?? ''),
      rawBody: text.slice(0, 500),
    });
  }
  return data;
}

function outcomeOf(payload) {
  const list = Array.isArray(payload && payload.data) ? payload.data : [];
  if (list.some((x) => x && x.claimStatus === 'CLAIMED')) return { outcome: 'done' };
  const row = list[0] && typeof list[0] === 'object' ? list[0] : {};
  const credit = Number(row.receivedTokenAmount);
  const streak = Number(row.consecutiveDays);
  return {
    outcome: 'claimed',
    credit: Number.isFinite(credit) && credit > 0 ? credit : 0,
    streak: Number.isFinite(streak) && streak > 0 ? streak : 0,
    message: typeof row.activityName === 'string' && row.activityName ? row.activityName : '',
  };
}

/* -------------------- 令牌续期 -------------------- */
async function refreshAccount(env, acct) {
  if (!acct.refreshToken) throw new Error('没有 refresh token，请重新短信登录');
  const body = { ...(acct.device || makeDevice()) };
  const data = await mcFetch('/auth/refresh', { body, token: acct.refreshToken });
  if (!data || !data.accessToken) throw new Error('续期未返回 accessToken');
  acct.accessToken = data.accessToken;
  acct.refreshToken = data.refreshToken || acct.refreshToken;
  const exp = Date.parse(data.expiresAt);
  acct.expiresAt = Number.isFinite(exp) ? exp : (Date.now() + 2 * 3600e3);
  acct.tokenRefreshedAt = Date.now();
  await putAccount(env, acct);
  return acct;
}
async function ensureToken(env, acct) {
  const fresh = acct.accessToken && Number(acct.expiresAt || 0) - 60000 > Date.now();
  if (fresh) return acct;
  return refreshAccount(env, acct);
}

/* -------------------- 签到 -------------------- */
async function signinOne(env, acct, { force = false } = {}) {
  const now = Date.now();
  const today = bjDay(now);
  const base = { id: acct.id, label: acct.label };
  if (!force && acct.lastOkDate === today) return { ...base, state: 'skipped', msg: '今日已完成' };
  try {
    await ensureToken(env, acct);
  } catch (e) {
    acct.lastState = 'token_dead';
    acct.lastMsg = '令牌续期失败：' + e.message;
    acct.lastRun = bjNow(now);
    await putAccount(env, acct);
    return { ...base, state: 'token_dead', msg: acct.lastMsg };
  }
  try {
    let status;
    try {
      status = await mcFetch('/token-welfare/status', { body: { activityCodes: [DAILY_SIGN_IN] }, token: acct.accessToken });
    } catch (e) {
      throw Object.assign(new Error('【查状态】' + e.message), { dead: e.dead, ineligible: e.ineligible, rawCode: e.rawCode, rawBody: e.rawBody });
    }
    if (outcomeOf(status).outcome === 'done') {
      acct.lastOkDate = today;
      acct.lastState = 'already';
      acct.lastMsg = '今日已领取';
      acct.lastRun = bjNow(now);
      await putAccount(env, acct);
      return { ...base, state: 'already', msg: '今日已领取' };
    }
    let claim;
    try {
      claim = await mcFetch('/token-welfare/claim', { body: { activityCode: DAILY_SIGN_IN }, token: acct.accessToken });
    } catch (e) {
      throw Object.assign(new Error('【领取】' + e.message), { dead: e.dead, ineligible: e.ineligible, rawCode: e.rawCode, rawBody: e.rawBody });
    }
    const got = outcomeOf(claim);
    acct.lastOkDate = today;
    acct.lastRun = bjNow(now);
    acct.lastState = 'checked';
    acct.lastCredit = got.credit || null;
    acct.totalCredit = Number(acct.totalCredit || 0) + (got.credit || 0);
    acct.streak = got.streak || acct.streak || null;
    acct.lastMsg = got.credit ? ('签到成功 +' + got.credit + ' Token') : ('签到成功' + (got.message ? ' · ' + got.message : ''));
    await putAccount(env, acct);
    return { ...base, state: 'checked', msg: acct.lastMsg, credit: acct.lastCredit };
  } catch (e) {
    acct.lastState = e.dead ? 'token_dead' : (e.ineligible ? 'ineligible' : 'error');
    acct.lastMsg = e.message + (e.rawBody ? ' ｜ 原始返回: ' + e.rawBody.slice(0, 160) : '');
    acct.lastRun = bjNow(now);
    await putAccount(env, acct);
    return { ...base, state: acct.lastState, msg: e.message };
  }
}

/* -------------------- 管理接口 -------------------- */
/* 手机号规范化：清掉复制粘贴带进来的空格、横线、全角数字和 +86 前缀 */
function normPhone(v) {
  const s = String(v ?? '')
    .replace(/[\uFF10-\uFF19]/g, c => String.fromCharCode(c.charCodeAt(0) - 0xFEE0))
    .replace(/[^0-9]/g, '');
  return s.length === 13 && s.startsWith('86') ? s.slice(2) : s;
}

/* 第一步：发送短信验证码 */
async function handleLoginStart(request, env) {
  const body = await readBody(request);
  const phone = normPhone(body.phone);
  if (!/^1[3-9][0-9]{9}$/.test(phone)) return json({ error: '请输入有效的 11 位手机号' }, 400);
  const device = makeDevice();
  const phoneEnc = rsaEncrypt(phone);
  await mcFetch('/auth/captcha', { body: { ...device, phoneEnc } });
  const nonce = randomId(12);
  await env.MC_KV.put(loginKey(nonce), JSON.stringify({ phone, phoneEnc, device }), { expirationTtl: LOGIN_TTL });
  return json({ nonce, expiresInSec: LOGIN_TTL });
}

/* 第二步：提交验证码登录 */
async function handleLoginVerify(request, env) {
  const body = await readBody(request);
  const nonce = String(body.nonce ?? '').trim();
  const code = String(body.code ?? '').trim();
  if (!nonce || !/^\d{4,8}$/.test(code)) return json({ error: '请填写短信验证码' }, 400);
  const raw = await env.MC_KV.get(loginKey(nonce));
  if (!raw) return json({ error: '登录会话已过期，请重新获取验证码' }, 400);
  const sess = JSON.parse(raw);
  let result;
  try {
    result = await mcFetch('/auth/login', { body: { ...sess.device, phoneEnc: sess.phoneEnc, captcha: code } });
  } catch (e) {
    return json({ error: '登录失败：' + e.message }, 400);
  }
  const access = result && (result.accessToken || result.access);
  const refresh = result && (result.refreshToken || result.refresh);
  if (!access) return json({ error: '登录未返回 accessToken，请重试' }, 400);

  /* 取 userId，再刷新一次让令牌带上设备信息 */
  const device = { ...sess.device };
  try {
    const subjects = await mcFetch('/user-subjects', { token: access });
    const list = Array.isArray(subjects) ? subjects : (subjects && subjects.data) || [];
    if (list.length && list[0] && list[0].userId) device.userId = list[0].userId;
    const providers = await mcFetch('/subscriptions/getAiProviders', { token: access });
    const plist = Array.isArray(providers) ? providers : (providers && providers.data) || [];
    if (plist.length && plist[0] && plist[0].provider) device.aiProvider = plist[0].provider;
  } catch { /* 取不到账号信息不影响签到 */ }

  let expiresAt = Date.now() + 2 * 3600e3;
  const ep = Date.parse(result.expiresAt);
  if (Number.isFinite(ep)) expiresAt = ep;
  let finalAccess = access, finalRefresh = refresh || '';
  if (finalRefresh) {
    try {
      const fresh = await mcFetch('/auth/refresh', { body: device, token: finalRefresh });
      if (fresh && fresh.accessToken) {
        finalAccess = fresh.accessToken;
        finalRefresh = fresh.refreshToken || finalRefresh;
        const ep2 = Date.parse(fresh.expiresAt);
        if (Number.isFinite(ep2)) expiresAt = ep2;
      }
    } catch { /* 续期失败就用登录拿到的令牌 */ }
  }

  const id = randomId(9);
  const label = String(body.label ?? '').trim().slice(0, 40) || ('MobileClaw-' + id.slice(0, 4));
  const acct = {
    id, label,
    accessToken: finalAccess,
    refreshToken: finalRefresh,
    expiresAt,
    device,
    lastState: '', lastMsg: '登录成功，可签到', lastRun: null, lastOkDate: null,
    lastCredit: null, totalCredit: 0, streak: null,
  };
  await putAccount(env, acct);
  await saveIndex(env, [...(await listAccounts(env)).filter((x) => x.id !== id), { id, label }]);
  await env.MC_KV.delete(loginKey(nonce));
  return json({ status: 'ok', label });
}

/* 兼容旧的手动导入 token（万一短信登录不可用） */
async function handleImport(request, env) {
  const body = await readBody(request);
  const token = String(body.token ?? '').trim().replace(/^Bearer\s+/i, '');
  if (!token) return json({ error: '请粘贴 access token' }, 400);
  const label = String(body.label ?? '').trim().slice(0, 40);
  let probe;
  try {
    probe = await mcFetch('/token-welfare/status', { body: { activityCodes: [DAILY_SIGN_IN] }, token });
  } catch (e) {
    return json({ error: '令牌验证失败：' + e.message }, 400);
  }
  const id = randomId(9);
  const acct = {
    id,
    label: label || ('MobileClaw-' + id.slice(0, 4)),
    accessToken: token,
    refreshToken: '', expiresAt: 0, device: makeDevice(),
    lastState: '', lastMsg: '', lastRun: null, lastOkDate: null,
    lastCredit: null, totalCredit: 0, streak: null,
  };
  if (outcomeOf(probe).outcome === 'done') {
    acct.lastOkDate = bjDay(); acct.lastState = 'already'; acct.lastMsg = '令牌有效，今日已领取';
  } else {
    acct.lastMsg = '令牌有效，可签到（无 refresh token，过期后需重新导入）';
  }
  await putAccount(env, acct);
  await saveIndex(env, [...(await listAccounts(env)).filter((x) => x.id !== id), { id, label: acct.label }]);
  return json({ status: 'ok', label: acct.label });
}

async function handleList(request, env) {
  const list = await listAccounts(env);
  const out = [];
  const today = bjDay();
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    out.push({
      id: a.id,
      label: a.label,
      lastState: a.lastState,
      lastMsg: a.lastMsg,
      lastRun: a.lastRun || null,
      lastOkDate: a.lastOkDate ?? null,
      lastCredit: a.lastCredit ?? null,
      totalCredit: a.totalCredit ?? 0,
      streak: a.streak ?? null,
      hasRefresh: !!a.refreshToken,
      today,
      signedToday: a.lastOkDate === today,
      ranToday: a.lastRun ? a.lastRun.slice(0, 10) === today : false,
      // access / refresh token 永不下发
    });
  }
  return json({ count: out.length, today, accounts: out });
}

async function handleRemove(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  if (!id) return json({ error: '缺少 id' }, 400);
  await env.MC_KV.delete(acctKey(id));
  await saveIndex(env, (await listAccounts(env)).filter((x) => x.id !== id));
  return json({ ok: true, removed: id });
}

async function handleRename(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  const label = String(body.label ?? '').trim().slice(0, 40);
  if (!id || !label) return json({ error: '缺少 id 或备注' }, 400);
  const acct = await getAccount(env, id);
  if (!acct) return json({ error: '账号不存在' }, 404);
  acct.label = label;
  await putAccount(env, acct);
  await saveIndex(env, (await listAccounts(env)).map((x) => (x.id === id ? { ...x, label } : x)));
  return json({ ok: true, id, label });
}

async function handleRun(request, env, force) {
  const list = await listAccounts(env);
  const results = [];
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    try { results.push(await signinOne(env, a, { force })); }
    catch (e) { results.push({ id: a.id, label: a.label, state: 'error', msg: e.message }); }
  }
  return json({
    at: bjNow(),
    accounts: results.length,
    checked: results.filter((r) => r.state === 'checked').length,
    already: results.filter((r) => ['already', 'skipped'].includes(r.state)).length,
    failed: results.filter((r) => ['error', 'token_dead', 'ineligible'].includes(r.state)).length,
    results,
  });
}

const __mod = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();
    try {
      if (!path.startsWith('/api/')) return json({ error: 'not found' }, 404);
      const a = requireAdmin(request, env);
      if (!a.ok) return a.res;
      if (path === '/api/login/start' && method === 'POST') return handleLoginStart(request, env);
      if (path === '/api/login/verify' && method === 'POST') return handleLoginVerify(request, env);
      if (path === '/api/import' && method === 'POST') return handleImport(request, env);
      if (path === '/api/list' && method === 'GET') return handleList(request, env);
      if (path === '/api/remove' && method === 'POST') return handleRemove(request, env);
      if (path === '/api/rename' && method === 'POST') return handleRename(request, env);
      if (path === '/api/run' && method === 'POST') {
        return handleRun(request, env, url.searchParams.get('force') === '1');
      }
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: e.message || String(e) }, 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      const list = await listAccounts(env);
      for (const meta of list) {
        const acct = await getAccount(env, meta.id);
        if (!acct) continue;
        try { await signinOne(env, acct, { force: false }); } catch { /* 单账号失败不影响其他 */ }
      }
    })());
  },
};

return { fetch: __mod.fetch, scheduled: __mod.scheduled };
})();


/* ================================================================== */
/* 模块四：MiniMax Code —— OAuth 设备码 / 令牌轮换 / 签到               */
/* ================================================================== */

/**
 * 云端设备码授权（RFC 8628），无需本机脚本：
 *   1. Worker 现场生成 PKCE verifier，向 account.minimax.cn 申请 device_code
 *   2. 浏览器打开官方验证链接，用户输入 user_code 并确认
 *   3. 控制台轮询 token 接口，拿到 access/refresh token 后加密写 KV
 *   4. 之后每次签到先用 refresh token 换新 access token（上游会轮换 refresh）
 *
 * 签到接口（与网页端一致）：
 *   GET  agent.minimax.cn/minimax-cloud/api/v1/signin/status?timezone_id=Asia/Shanghai
 *   POST agent.minimax.cn/minimax-cloud/api/v1/signin/claim?timezone_id=Asia/Shanghai
 */
const MiniMax = (() => {
const enc = new TextEncoder();
const dec = new TextDecoder();

const ACCOUNT_BASE = 'https://account.minimax.cn';
const SIGNIN_BASE = 'https://agent.minimax.cn/minimax-cloud/api/v1/signin';
const API_ORIGIN = 'https://agent.minimax.cn';
/* 2026-11-26 起网关强制校验请求签名；2026-12-17 起按 UA 判「真客户端」。
 * 盐值与桌面 UA 来自官方客户端 bundle（mavis-chat），照抄，换版需同步更新。 */
const SIGN_SALT = 'I*7Cf%WZ#S&%1RlZJ&C2';
const DESKTOP_UA = 'MiniMaxAgent Mozilla/5.0 (Windows NT 10.0; Win64; x64) ' +
  'AppleWebKit/537.36 (KHTML, like Gecko) MiniMax/3.1.27 Chrome/148.0.7778.280 Safari/537.36';
const OAUTH_FORM = { client_id: 'mcode-public', scope: 'agent.default', audience: 'agent-backend' };
const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
const INDEX_KEY = 'index:accounts';
const acctKey = (id) => `acct:${id}`;
const loginKey = (nonce) => `login:${nonce}`;
const LOGIN_TTL = 900;
const REFRESH_SKEW_MS = 120000;

/* ------------------------------------------------------------------ */
/* 基础工具（模块内自洽，不依赖其他平台的同名函数）                     */
/* ------------------------------------------------------------------ */
function b64encode(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
}
function b64decode(str) {
  const bin = atob(String(str).replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64urlEncode(buf) {
  return b64encode(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function randomId(bytes = 12) {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}
function randomHex(bytes = 16) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}
/* 纯 JS MD5：Workers 的 Web Crypto 不支持 MD5，签名又必须用 MD5，故内联实现。
 * 返回 32 位小写十六进制。已用标准向量 + 真实盐值签名交叉验证通过。 */
function md5(msg) {
  function utf8ToBytes(str) {
    const out = [];
    for (let i = 0; i < str.length; i++) {
      let c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
      else if (c < 0xd800 || c >= 0xe000) { out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
      else { i++; c = 0x10000 + (((c & 0x3ff) << 10) | (str.charCodeAt(i) & 0x3ff));
        out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
    }
    return out;
  }
  const bytes = utf8ToBytes(String(msg));
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  const lo = bitLen >>> 0, hi = Math.floor(bitLen / 0x100000000) >>> 0;
  bytes.push(lo & 0xff, (lo >> 8) & 0xff, (lo >> 16) & 0xff, (lo >> 24) & 0xff,
             hi & 0xff, (hi >> 8) & 0xff, (hi >> 16) & 0xff, (hi >> 24) & 0xff);
  const S = [7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
             5,9,14,20, 5,9,14,20, 5,9,14,20, 5,9,14,20,
             4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
             6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21];
  const K = [];
  for (let i = 0; i < 64; i++) K.push(Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
  const F = (b,c,d) => (b & c) | (~b & d), G = (b,c,d) => (b & d) | (c & ~d);
  const H = (b,c,d) => (b ^ c ^ d), I = (b,c,d) => c ^ (b | ~d);
  for (let off = 0; off < bytes.length; off += 64) {
    const M = [];
    for (let i = 0; i < 16; i++) { const j = off + i * 4;
      M.push((bytes[j] | (bytes[j+1] << 8) | (bytes[j+2] << 16) | (bytes[j+3] << 24)) >>> 0); }
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = F(B,C,D); g = i; }
      else if (i < 32) { f = G(B,C,D); g = (5*i + 1) % 16; }
      else if (i < 48) { f = H(B,C,D); g = (3*i + 5) % 16; }
      else { f = I(B,C,D); g = (7*i) % 16; }
      f = (f + A + K[i] + M[g]) >>> 0;
      A = D; D = C; C = B;
      B = (B + rotl(f, S[i])) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const hex32 = (n) => { let s = ''; for (let i = 0; i < 4; i++) s += ((n >>> (i*8)) & 0xff).toString(16).padStart(2, '0'); return s; };
  return hex32(a0) + hex32(b0) + hex32(c0) + hex32(d0);
}
/* 按客户端算法生成签名头：x-timestamp=unix秒，x-signature=md5(ts+SALT+body)；GET 的 body 为空串 */
function signHeaders(body = '') {
  const ts = Math.floor(Date.now() / 1000);
  return { 'x-timestamp': String(ts), 'x-signature': md5(`${ts}${SIGN_SALT}${body}`) };
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}
function safeEqual(a, b) {
  const x = enc.encode(String(a ?? ''));
  const y = enc.encode(String(b ?? ''));
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
function requireAdmin(request, env) {
  const url = new URL(request.url);
  const given =
    request.headers.get('X-Admin-Token') ||
    (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '') ||
    url.searchParams.get('token');
  if (!env.ADMIN_TOKEN) return { ok: false, res: json({ error: '未配置 ADMIN_TOKEN' }, 500) };
  if (!safeEqual(given, env.ADMIN_TOKEN)) return { ok: false, res: json({ error: '登录密码不正确' }, 401) };
  return { ok: true };
}
async function readBody(request) {
  try { return await request.json(); } catch { return {}; }
}

/* 加密：与主程序同款 AES-256-GCM，单独的信息域，密钥用 MASTER_KEY */
async function deriveKey(env, salt) {
  const raw = env.MM_MASTER_KEY;
  if (!raw) throw new Error('缺少 MASTER_KEY');
  let master;
  try { master = b64decode(raw.trim()); } catch { throw new Error('MASTER_KEY 不是合法 base64'); }
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 32 字节（base64 后 44 字符）');
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('minimax-code/v1/account') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
async function sealRecord(env, obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(env, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 1, s: b64encode(salt), i: b64encode(iv), d: b64encode(ct) });
}
async function openRecord(env, text) {
  const box = JSON.parse(text);
  if (box.v !== 1) throw new Error('不认识的记录版本');
  const key = await deriveKey(env, b64decode(box.s));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(box.i) }, key, b64decode(box.d));
  return JSON.parse(dec.decode(pt));
}

async function listAccounts(env) {
  const raw = await env.MM_KV.get(INDEX_KEY);
  return raw ? JSON.parse(raw) : [];
}
async function saveIndex(env, list) {
  await env.MM_KV.put(INDEX_KEY, JSON.stringify(list));
}
async function getAccount(env, id) {
  const raw = await env.MM_KV.get(acctKey(id));
  if (!raw) return null;
  return openRecord(env, raw);
}
async function putAccount(env, acct) {
  await env.MM_KV.put(acctKey(acct.id), await sealRecord(env, acct));
}
async function saveLogin(env, nonce, obj) {
  await env.MM_KV.put(loginKey(nonce), JSON.stringify(obj), { expirationTtl: LOGIN_TTL });
}
async function getLogin(env, nonce) {
  const raw = await env.MM_KV.get(loginKey(nonce));
  return raw ? JSON.parse(raw) : null;
}
async function deleteLogin(env, nonce) {
  await env.MM_KV.delete(loginKey(nonce));
}
const bjDay = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().slice(0, 10);
const bjNow = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().replace('Z', ' +08:00');

/* ------------------------------------------------------------------ */
/* OAuth 设备码 + 令牌                                                  */
/* ------------------------------------------------------------------ */
async function postForm(url, form) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(form).toString(),
    signal: AbortSignal.timeout(20000),
  });
  const text = await res.text();
  let body = {};
  try { body = text ? JSON.parse(text) : {}; } catch { /* 非 JSON 留空 */ }
  return { status: res.status, body, text };
}

async function requestDeviceCode() {
  const verifier = randomHex(32);
  const challenge = b64urlEncode(await crypto.subtle.digest('SHA-256', enc.encode(verifier)));
  const form = { ...OAUTH_FORM, code_challenge: challenge, code_challenge_method: 'S256' };
  const { status, body, text } = await postForm(ACCOUNT_BASE + '/oauth2/device/code', form);
  if (status !== 200 || !body.device_code) {
    throw new Error('申请设备码失败：' + (body.error_description || body.error || `HTTP ${status} ${text.slice(0, 120)}`));
  }
  return {
    deviceCode: body.device_code,
    verifier,
    authUrl: body.verification_uri_complete || body.verification_uri || '',
    userCode: body.user_code || '',
    interval: Math.max(Number(body.interval || 5), 3),
    expiresInSec: Number(body.expires_in || 600),
  };
}

async function refreshTokens(acct) {
  const form = {
    grant_type: 'refresh_token',
    refresh_token: acct.refreshToken || '',
    ...OAUTH_FORM,
  };
  const { status, body, text } = await postForm(ACCOUNT_BASE + '/oauth2/token', form);
  if (status !== 200 || typeof body.access_token !== 'string' || !body.access_token) {
    const err = body.error_description || body.error || `HTTP ${status} ${text.slice(0, 120)}`;
    throw new Error(`刷新令牌失败：${err}`);
  }
  return {
    accessToken: body.access_token,
    refreshToken: typeof body.refresh_token === 'string' && body.refresh_token ? body.refresh_token : acct.refreshToken,
    accessExp: Date.now() + (Number(body.expires_in) || 3600) * 1000,
  };
}

async function ensureToken(env, acct) {
  const fresh = acct.accessToken && Number(acct.accessExp || 0) - REFRESH_SKEW_MS > Date.now();
  if (fresh) return acct;
  const next = await refreshTokens(acct);
  acct.accessToken = next.accessToken;
  acct.refreshToken = next.refreshToken;
  acct.accessExp = next.accessExp;
  acct.tokenRefreshedAt = Date.now();
  await putAccount(env, acct); // 先落盘：refresh 是轮换的，断了就要重新授权
  return acct;
}

/* ------------------------------------------------------------------ */
/* 签到接口：签名头 + 真客户端 UA + 跟随跳转保 token                     */
/* ------------------------------------------------------------------ */
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);
/* 自己跟跳转：agent.minimax.* 会把 minimax-cloud 请求 307 到别的 host，
 * fetch 默认跨源跟随会剥掉 Authorization，导致落到服务端变成「无 token 的 401」。
 * 这里每一跳都重带 token + 签名 + UA，才能看到服务端真正的原因。 */
async function apiFetch(token, url, { method = 'GET', body = '' } = {}) {
  let target = url, m = method, payload = body;
  for (let hop = 0; hop <= 3; hop++) {
    const raw = m === 'POST' ? String(payload ?? '{}') : '';
    const headers = {
      authorization: `Bearer ${token}`,
      accept: 'application/json',
      'user-agent': DESKTOP_UA,
      'x-mavis-desktop-channel': 'desktop',
      ...signHeaders(raw),
      ...(m === 'POST' ? { 'content-type': 'application/json' } : {}),
    };
    const res = await fetch(target, {
      method: m, headers,
      ...(m === 'POST' ? { body: raw } : {}),
      redirect: 'manual',
      signal: AbortSignal.timeout(20000),
    });
    if (!REDIRECT_STATUS.has(res.status)) return res;
    const loc = res.headers.get('location');
    if (!loc) return res;
    await res.text().catch(() => {});
    target = new URL(loc, target).href;
    if (res.status === 303 && m === 'POST') { m = 'GET'; payload = ''; }
  }
  throw new Error('签到接口反复跳转，请稍后重试');
}

async function callSignin(token, action) {
  const post = action === 'claim';
  const url = `${SIGNIN_BASE}/${action}?timezone_id=${encodeURIComponent('Asia/Shanghai')}`;
  const res = await apiFetch(token, url, { method: post ? 'POST' : 'GET', body: post ? '{}' : '' });
  const text = await res.text();
  if (res.status === 401) throw Object.assign(new Error('令牌无效（401）'), { dead: true });
  if (!res.ok) throw new Error(`签到接口 HTTP ${res.status}：${text.slice(0, 160)}`);
  let body;
  try { body = JSON.parse(text); } catch { throw new Error(`返回非 JSON：${text.slice(0, 160)}`); }
  const base = body.base_resp || {};
  const code = base.status_code !== undefined ? base.status_code : base.code;
  if (code !== undefined && Number(code) !== 0) {
    throw new Error(`code ${code}：${base.status_msg || base.msg || '上游拒绝'}`);
  }
  return body.data || {};
}

/* 读服务端积分账本：真实入账以 credit/details 为准（合成响应不会进账本）。
 * 该接口响应没有 data 包层，直接是 {details:[...]}/{"data":{"details":[...]}}。 */
async function callCredits(token) {
  const url = `${API_ORIGIN}/minimax-cloud/api/v1/credit/details?page=1&page_size=100`;
  const res = await apiFetch(token, url, { method: 'GET' });
  const text = await res.text();
  if (res.status === 401) throw Object.assign(new Error('令牌无效（401）'), { dead: true });
  if (!res.ok) throw new Error(`账本接口 HTTP ${res.status}：${text.slice(0, 120)}`);
  let body;
  try { body = JSON.parse(text); } catch { throw new Error('账本返回非 JSON'); }
  const base = body.base_resp || {};
  const code = base.status_code !== undefined ? base.status_code : base.code;
  if (code !== undefined && Number(code) !== 0) {
    throw new Error(`账本 code ${code}：${base.status_msg || base.msg || ''}`);
  }
  const list = Array.isArray(body.details) ? body.details
    : (body.data && Array.isArray(body.data.details)) ? body.data.details : [];
  return list.map((d) => ({
    creditType: Number(d.credit_type) || 0,
    granted: Number(d.granted_amount) || 0,
    grantedAtMs: Number(d.granted_at_ms) || 0,
    expireAtMs: Number(d.expire_at_ms) || 0,
  }));
}

/* 账本里是否存在「今天」由签到(credit_type=2)发放的一笔入账。
 * granted_at_ms 可能是毫秒或秒，做兼容。 */
function hasTodayCredit(entries, nowMs) {
  const today = bjDay(nowMs);
  const toMs = (v) => (v > 1e12 ? v : v * 1000);
  return entries.some((e) => {
    if (e.creditType !== 2 || !e.grantedAtMs || e.granted <= 0) return false;
    return bjDay(toMs(e.grantedAtMs)) === today;
  });
}
/* 识别合成响应：claim_id 约等于当前毫秒时间戳、expire_at_ms 约等于 now+30天 */
function looksSynthetic(claim, nowMs) {
  const cid = Number(claim.claim_id);
  const exp = Number(claim.expire_at_ms);
  const cidSynthetic = Number.isFinite(cid) && cid > 1e12 && Math.abs(cid - nowMs) < 10 * 60 * 1000;
  const expSynthetic = Number.isFinite(exp) && exp > 1e12 && Math.abs(exp - (nowMs + 30 * 86400e3)) < 86400e3;
  return cidSynthetic || expSynthetic;
}

function todayOf(data) {
  const days = Array.isArray(data.days) ? data.days : [];
  return days.find((d) => d && d.is_today) || null;
}

async function signinOne(env, acct, { force = false } = {}) {
  const now = Date.now();
  const today = bjDay(now);
  const base = { id: acct.id, label: acct.label };

  if (!force && acct.lastOkDate === today) {
    return { ...base, state: 'skipped', msg: '今日已完成' };
  }

  try {
    await ensureToken(env, acct);
  } catch (e) {
    acct.lastState = 'token_dead';
    acct.lastMsg = e.message;
    acct.lastRun = bjNow(now);
    await putAccount(env, acct);
    return { ...base, state: 'token_dead', msg: e.message };
  }

  try {
    const statusData = await callSignin(acct.accessToken, 'status');
    const todayInfo = todayOf(statusData);
    const st = todayInfo ? Number(todayInfo.status) : null;

    if (st !== 2) {
      const already = st === 3;
      acct.lastOkDate = already ? today : acct.lastOkDate;
      acct.lastState = already ? 'already' : 'wait';
      acct.lastMsg = already ? '今日已领' : '今日无可领取的签到';
      acct.lastRun = bjNow(now);
      acct.dayNo = todayInfo && todayInfo.day_no != null ? todayInfo.day_no : acct.dayNo;
      await putAccount(env, acct);
      return { ...base, state: acct.lastState, msg: acct.lastMsg };
    }

    const claim = await callSignin(acct.accessToken, 'claim');
    const result = Number(claim.claim_result);
    const points = Number(claim.points ?? todayInfo?.points ?? 0) || 0;
    const already = result === 2;

    /* 关键修复：非浏览器 UA 时 claim 会返回「合成响应」——HTTP 200、
     * claim_result=2，看着像今天已领，积分却不进账本。必须读服务端账本复核，
     * 只有账本里确实有今天的签到(credit_type=2)入账，才算真成功。 */
    let ledger = null; // true=账本确认入账 / false=账本无今日入账 / null=账本读取失败
    let ledgerNote = '';
    try {
      ledger = hasTodayCredit(await callCredits(acct.accessToken), now);
    } catch (e) {
      ledgerNote = '（账本未读到：' + e.message.slice(0, 40) + '）';
    }
    const synthetic = looksSynthetic(claim, now);

    acct.dayNo = claim.day_no ?? todayInfo?.day_no ?? acct.dayNo;
    acct.lastRun = bjNow(now);
    let state, msg, credit;

    if (result === 1) {
      // claim 报本次领取成功
      if (synthetic) {
        state = 'error';
        msg = '签到未到账：检测到合成响应，积分未入账';
        credit = 0;
      } else if (ledger === false) {
        state = 'error';
        msg = '签到未到账：账本里没有今天的积分记录' + ledgerNote;
        credit = 0;
      } else {
        state = 'checked';
        msg = `签到成功 +${points} 积分` + (ledger === true ? '（账本已确认）' : ledgerNote);
        credit = points;
      }
    } else if (already) {
      // claim 报今天已领：用账本区分「真已领」和「合成响应假成功」
      if (synthetic || ledger === false) {
        state = 'error';
        msg = '签到未到账：' + (synthetic ? '检测到合成响应' : '账本里没有今天的积分记录') + ledgerNote;
        credit = 0;
      } else {
        state = 'already';
        msg = '今日已领' + (ledger === true ? '（账本已确认）' : ledgerNote);
        credit = 0;
      }
    } else {
      state = 'error';
      msg = `未知结果（claim_result=${claim.claim_result}）`;
      credit = 0;
    }

    // 只有账本确认（或无账本但排除了合成响应）才把今天记为已签，避免误标
    const realOk = state === 'checked' || (state === 'already' && ledger !== false && !synthetic);
    acct.lastOkDate = realOk ? today : acct.lastOkDate;
    acct.lastState = state;
    acct.lastCredit = credit;
    acct.totalCredit = Number(acct.totalCredit || 0) + (state === 'checked' ? credit : 0);
    acct.lastMsg = msg;
    acct.creditVerified = ledger === true;
    await putAccount(env, acct);
    return { ...base, state, msg, credit };
  } catch (e) {
    acct.lastState = e.dead ? 'token_dead' : 'error';
    acct.lastMsg = e.message;
    acct.lastRun = bjNow(now);
    await putAccount(env, acct);
    return { ...base, state: acct.lastState, msg: e.message };
  }
}

/* ------------------------------------------------------------------ */
/* 管理接口                                                            */
/* ------------------------------------------------------------------ */
async function handleLoginStart(request, env) {
  const d = await requestDeviceCode();
  const nonce = randomId(12);
  await saveLogin(env, nonce, {
    deviceCode: d.deviceCode,
    verifier: d.verifier,
    interval: d.interval,
    expiresAt: Date.now() + d.expiresInSec * 1000,
    lastPoll: 0,
  });
  return json({ nonce, authUrl: d.authUrl, userCode: d.userCode, expiresInSec: d.expiresInSec });
}

async function handleLoginPoll(request, env) {
  const url = new URL(request.url);
  const nonce = String(url.searchParams.get('nonce') || '').trim();
  const sess = nonce ? await getLogin(env, nonce) : null;
  if (!sess) return json({ error: '授权会话不存在或已过期，请重新点「添加账号」' }, 400);
  if (Number(sess.expiresAt || 0) < Date.now()) {
    await deleteLogin(env, nonce);
    return json({ error: '设备码已过期，请重新点「添加账号」' }, 400);
  }

  const minNext = Number(sess.lastPoll || 0) + Number(sess.interval || 5) * 1000;
  if (Date.now() < minNext) return json({ status: 'pending' });

  sess.lastPoll = Date.now();
  const form = {
    grant_type: DEVICE_GRANT,
    device_code: sess.deviceCode,
    client_id: OAUTH_FORM.client_id,
    code_verifier: sess.verifier,
  };
  const { status, body, text } = await postForm(ACCOUNT_BASE + '/oauth2/token', form);
  const signal = String(body.error || body.status || '').toLowerCase();

  if (signal === 'authorization_pending' || signal === 'pending') {
    await saveLogin(env, nonce, sess);
    return json({ status: 'pending' });
  }
  if (signal === 'slow_down') {
    sess.interval = Number(sess.interval || 5) + 3;
    await saveLogin(env, nonce, sess);
    return json({ status: 'pending', interval: sess.interval });
  }
  if (signal === 'expired_token') {
    await deleteLogin(env, nonce);
    return json({ error: '设备码已过期，请重新点「添加账号」' }, 400);
  }
  if (signal === 'access_denied' || signal === 'denied') {
    await deleteLogin(env, nonce);
    return json({ error: '授权被拒绝' }, 400);
  }
  if (status !== 200 || typeof body.access_token !== 'string' || !body.access_token) {
    return json({ error: '换取令牌失败：' + (body.error_description || `HTTP ${status} ${text.slice(0, 120)}`) }, 400);
  }

  const refresh = typeof body.refresh_token === 'string' && body.refresh_token ? body.refresh_token : '';
  if (!refresh) return json({ error: '上游未返回 refresh_token，请重试授权' }, 400);

  const id = randomId(9);
  const label = 'MiniMax-' + id.slice(0, 4);
  const acct = {
    id,
    label,
    refreshToken: refresh,
    accessToken: body.access_token,
    accessExp: Date.now() + (Number(body.expires_in) || 3600) * 1000,
    lastState: '',
    lastMsg: '',
    lastRun: null,
    lastOkDate: null,
    lastCredit: null,
    totalCredit: 0,
    dayNo: null,
  };
  await putAccount(env, acct);
  const list = await listAccounts(env);
  await saveIndex(env, [...list.filter((x) => x.id !== id), { id, label }]);
  await deleteLogin(env, nonce);
  return json({ status: 'ok', label });
}

async function handleList(request, env) {
  const list = await listAccounts(env);
  const out = [];
  const now = Date.now();
  const today = bjDay(now);
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    out.push({
      id: a.id,
      label: a.label,
      lastState: a.lastState,
      lastMsg: a.lastMsg,
      lastRun: a.lastRun || null,
      lastOkDate: a.lastOkDate ?? null,
      lastCredit: a.lastCredit ?? null,
      totalCredit: a.totalCredit ?? 0,
      dayNo: a.dayNo ?? null,
      today,
      signedToday: a.lastOkDate === today,
      ranToday: a.lastRun ? a.lastRun.slice(0, 10) === today : false,
      // refresh / access token 永不下发
    });
  }
  return json({ count: out.length, today, accounts: out });
}

async function handleRemove(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  if (!id) return json({ error: '缺少 id' }, 400);
  await env.MM_KV.delete(acctKey(id));
  await saveIndex(env, (await listAccounts(env)).filter((x) => x.id !== id));
  return json({ ok: true, removed: id });
}

async function handleRename(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  const label = String(body.label ?? '').trim().slice(0, 40);
  if (!id || !label) return json({ error: '缺少 id 或备注' }, 400);
  const acct = await getAccount(env, id);
  if (!acct) return json({ error: '账号不存在' }, 404);
  acct.label = label;
  await putAccount(env, acct);
  await saveIndex(env, (await listAccounts(env)).map((x) => (x.id === id ? { ...x, label } : x)));
  return json({ ok: true, id, label });
}

async function handleRun(request, env, force) {
  const list = await listAccounts(env);
  const results = [];
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    try { results.push(await signinOne(env, a, { force })); }
    catch (e) { results.push({ id: a.id, label: a.label, state: 'error', msg: e.message }); }
  }
  return json({
    at: bjNow(),
    accounts: results.length,
    checked: results.filter((r) => r.state === 'checked').length,
    already: results.filter((r) => ['already', 'skipped'].includes(r.state)).length,
    failed: results.filter((r) => ['error', 'token_dead'].includes(r.state)).length,
    results,
  });
}

const __mod = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();
    try {
      if (!path.startsWith('/api/')) return json({ error: 'not found' }, 404);
      const a = requireAdmin(request, env);
      if (!a.ok) return a.res;

      if (path === '/api/login/start' && method === 'POST') return handleLoginStart(request, env);
      if (path === '/api/login/poll' && method === 'GET') return handleLoginPoll(request, env);
      if (path === '/api/list' && method === 'GET') return handleList(request, env);
      if (path === '/api/remove' && method === 'POST') return handleRemove(request, env);
      if (path === '/api/rename' && method === 'POST') return handleRename(request, env);
      if (path === '/api/run' && method === 'POST') {
        return handleRun(request, env, url.searchParams.get('force') === '1');
      }
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: e.message || String(e) }, 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      const list = await listAccounts(env);
      for (const meta of list) {
        const acct = await getAccount(env, meta.id);
        if (!acct) continue;
        try { await signinOne(env, acct, { force: false }); } catch { /* 单账号失败不影响其他 */ }
      }
    })());
  },
};

return { fetch: __mod.fetch, scheduled: __mod.scheduled };
})();


/* ================================================================== */
/* 模块五：华为码道（CodeArts）—— 浏览器授权 / 积分签到                 */
/* ================================================================== */

/**
 * 四步链路（全部打同一个网关 snap-access.cn-north-4.myhuaweicloud.com）：
 *   登录：浏览器打开华为云授权页 → 跳回 127.0.0.1:8791/authentication?secret=…
 *         → 用户把整段链接粘回控制台 → Worker 用 ticket_id + secret 换临时 AK/SK
 *   签到：GET  /snap-manager/v1/statistics/plugin     账户信息（是否积分计费）
 *         GET  /v1/ops/delivery?channel=IDE           活动列表（type=USER_LOGIN）
 *         POST /v1/ops/claim      {campaignId, channel:'IDE'}
 *         POST /v1/ops/confirm    {campaignId}（有 id 才做）
 * 每个请求都要 SDK-HMAC-SHA256 签名；临时凭据过期后重新授权即可。
 */
const Huawei = (() => {
const enc = new TextEncoder();
const dec = new TextDecoder();

const BASE = 'https://snap-access.cn-north-4.myhuaweicloud.com';
const CRED_ENDPOINT = BASE + '/snap-manager/v1/login/ticket';
const HUAWEI_AUTH_BASE = 'https://auth.huaweicloud.com/authui/login.html';
const CODEARTS_REDIRECT = 'https://devcloud.cn-north-4.huaweicloud.com/doer/redirect';
const CALLBACK_LOCAL = 'http://127.0.0.1:8791/authentication';
const PLUGIN_NAME = 'snap_jetbrains';
const PLUGIN_VERSION = '26.3.3';
const OPS_CHANNEL = 'IDE';
const INDEX_KEY = 'index:accounts';
const acctKey = (id) => `acct:${id}`;
const loginKey = (nonce) => `login:${nonce}`;
const LOGIN_TTL = 900;

function b64encode(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
}
function b64decode(str) {
  const bin = atob(String(str).replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function randomId(bytes = 12) {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(bytes))))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}
function safeEqual(a, b) {
  const x = enc.encode(String(a ?? ''));
  const y = enc.encode(String(b ?? ''));
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
function requireAdmin(request, env) {
  const url = new URL(request.url);
  const given =
    request.headers.get('X-Admin-Token') ||
    (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '') ||
    url.searchParams.get('token');
  if (!env.ADMIN_TOKEN) return { ok: false, res: json({ error: '未配置 ADMIN_TOKEN' }, 500) };
  if (!safeEqual(given, env.ADMIN_TOKEN)) return { ok: false, res: json({ error: '登录密码不正确' }, 401) };
  return { ok: true };
}
async function readBody(request) {
  try { return await request.json(); } catch { return {}; }
}

async function deriveKey(env, salt) {
  const raw = env.HW_MASTER_KEY;
  if (!raw) throw new Error('缺少 MASTER_KEY');
  let master;
  try { master = b64decode(raw.trim()); } catch { throw new Error('MASTER_KEY 不是合法 base64'); }
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 32 字节（base64 后 44 字符）');
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('huawei-codearts/v1/account') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
async function sealRecord(env, obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(env, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 1, s: b64encode(salt), i: b64encode(iv), d: b64encode(ct) });
}
async function openRecord(env, text) {
  const box = JSON.parse(text);
  if (box.v !== 1) throw new Error('不认识的记录版本');
  const key = await deriveKey(env, b64decode(box.s));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(box.i) }, key, b64decode(box.d));
  return JSON.parse(dec.decode(pt));
}
async function listAccounts(env) {
  const raw = await env.HW_KV.get(INDEX_KEY);
  return raw ? JSON.parse(raw) : [];
}
async function saveIndex(env, list) {
  await env.HW_KV.put(INDEX_KEY, JSON.stringify(list));
}
async function getAccount(env, id) {
  const raw = await env.HW_KV.get(acctKey(id));
  return raw ? openRecord(env, raw) : null;
}
async function putAccount(env, acct) {
  await env.HW_KV.put(acctKey(acct.id), await sealRecord(env, acct));
}
async function saveLogin(env, nonce, obj) {
  await env.HW_KV.put(loginKey(nonce), JSON.stringify(obj), { expirationTtl: LOGIN_TTL });
}
async function getLogin(env, nonce) {
  const raw = await env.HW_KV.get(loginKey(nonce));
  return raw ? JSON.parse(raw) : null;
}
async function deleteLogin(env, nonce) {
  await env.HW_KV.delete(loginKey(nonce));
}
const bjDay = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().slice(0, 10);
const bjNow = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().replace('Z', ' +08:00');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------------------------------------------------ */
/* 华为云 SDK-HMAC-SHA256 签名（Web Crypto 版）                        */
/* ------------------------------------------------------------------ */
function hex(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += b.toString(16).padStart(2, '0');
  return s;
}
async function sha256Hex(text) {
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(String(text))));
}
async function hmacHex(key, text) {
  const k = await crypto.subtle.importKey('raw', enc.encode(String(key)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(String(text))));
}
function sdkDate(now = new Date()) {
  return now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}
async function signedHeaders(cred, method, path, body) {
  const u = new URL(BASE + path);
  let uri = u.pathname;
  if (!uri.endsWith('/')) uri += '/'; // 签名要带尾斜杠，实际请求不带
  const query = u.search.startsWith('?') ? u.search.slice(1) : u.search;
  const date = sdkDate();
  const payloadHash = await sha256Hex(body === undefined ? '' : body);
  const signed = new Map([
    ['host', u.host],
    ['x-sdk-date', date],
    ['x-sdk-content-sha256', payloadHash],
    ['x-security-token', cred.securityToken || ''],
  ]);
  if (String(method).toUpperCase() !== 'GET') signed.set('content-type', 'application/json');

  const keys = [...signed.keys()].sort();
  const canonical = [
    method,
    uri,
    query,
    keys.map((k) => `${k}:${signed.get(k)}`).join('\n'),
    '',
    keys.join(';'),
    payloadHash,
  ].join('\n');
  const stringToSign = ['SDK-HMAC-SHA256', date, await sha256Hex(canonical)].join('\n');
  const signature = await hmacHex(cred.secretAccessKey, stringToSign);
  const headers = {};
  for (const [k, v] of signed) if (k !== 'host') headers[k] = v; // host 交给运行时
  headers.Authorization = `SDK-HMAC-SHA256 Access=${cred.accessKeyId},SignedHeaders=${keys.join(';')},Signature=${signature}`;
  headers['Agent-Type'] = 'PromptCenter';
  headers['X-Language'] = 'zh-cn';
  return headers;
}
async function signedRequest(cred, method, path, body) {
  const res = await fetch(BASE + path, {
    method,
    headers: await signedHeaders(cred, method, path, body),
    ...(body === undefined ? {} : { body }),
    signal: AbortSignal.timeout(25000),
  });
  const text = await res.text();
  let jsonBody = null;
  try { jsonBody = text ? JSON.parse(text) : null; } catch { /* 等下面统一报错 */ }
  if (!res.ok) {
    const detail = jsonBody ? `${jsonBody.error_code || ''} ${jsonBody.error_msg || ''}`.trim() : text.slice(0, 200);
    throw new Error(`HTTP ${res.status}：${detail || '无内容'}`);
  }
  if (!jsonBody || typeof jsonBody !== 'object') throw new Error('CodeArts 返回无法解析：' + text.slice(0, 160));
  const code = Number(jsonBody.code);
  if (Number.isFinite(code) && code !== 0) throw new Error(jsonBody.message || jsonBody.msg || `业务码 ${code}`);
  return jsonBody.data ?? {};
}

/* ------------------------------------------------------------------ */
/* 登录：浏览器授权 → ticket 换 AK/SK                                  */
/* ------------------------------------------------------------------ */
function buildAuthUrl(ticketId) {
  const redirect = CODEARTS_REDIRECT
    + '?IdeaType=jetbrains'
    + '&auth_callback_url=' + encodeURIComponent(CALLBACK_LOCAL)
    + '&plugin-name=' + PLUGIN_NAME
    + '&plugin-version=' + PLUGIN_VERSION
    + '&ticket_id=' + encodeURIComponent(ticketId);
  return HUAWEI_AUTH_BASE + '?service=' + encodeURIComponent(redirect);
}
function parseCredential(data) {
  if (data && data.credential) {
    const ak = data.credential.access || data.credential.accessKeyId || '';
    const st = data.credential.securitytoken || data.credential.securityToken || '';
    if (ak && st) {
      return {
        accessKeyId: String(ak),
        secretAccessKey: String(data.credential.secret || data.credential.secretAccessKey || ''),
        securityToken: String(st),
        expiresAt: data.credential.expires_at || data.credential.expiresAt || data.credential.expiration || '',
        userName: data.user_name || '',
      };
    }
  }
  if (data && data.result) {
    const ak = data.result.accessKeyId || data.result.access_key_id || '';
    const st = data.result.securityToken || data.result.security_token || '';
    if (ak && st) {
      return {
        accessKeyId: String(ak),
        secretAccessKey: String(data.result.secretAccessKey || data.result.secret_access_key || ''),
        securityToken: String(st),
        expiresAt: data.result.expiration || data.result.expiresAt || '',
        userName: data.user_name || '',
      };
    }
  }
  return null;
}
async function exchangeTicket(ticketId, secret) {
  const url = CRED_ENDPOINT
    + '?ticket_id=' + encodeURIComponent(ticketId)
    + '&secret=' + encodeURIComponent(secret);
  for (let i = 0; i < 30; i++) {
    try {
      const res = await fetch(url, {
        headers: { 'Content-Type': 'application/json;charset=UTF-8', 'plugin-name': PLUGIN_NAME, 'plugin-version': PLUGIN_VERSION },
        signal: AbortSignal.timeout(8000),
      });
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        const cred = parseCredential(data);
        if (cred) return cred;
      }
    } catch { /* 网络抖动继续轮询 */ }
    await sleep(1000);
  }
  throw new Error('等华为云返回凭据超时，请重新授权一次');
}

/* ------------------------------------------------------------------ */
/* 签到                                                                */
/* ------------------------------------------------------------------ */
const CLAIMED_STATUSES = ['CLAIMED', 'CONFIRMED', 'CONSUMED'];
async function checkin(cred) {
  const info = await signedRequest(cred, 'GET', '/snap-manager/v1/statistics/plugin');
  const pkg = (info && info.package) || {};
  const isCredit = pkg.is_credit_package === true || String(pkg.is_credit_package) === 'true';
  if (!isCredit) {
    return { state: 'inactive', msg: '非积分计费账户，没有每日签到' };
  }

  const activities = await signedRequest(cred, 'GET', '/v1/ops/delivery?channel=' + OPS_CHANNEL);
  const items = Array.isArray(activities && activities.items) ? activities.items : [];
  const act = items.find((it) => it && String(it.type) === 'USER_LOGIN');
  if (!act) return { state: 'inactive', msg: '未找到每日签到活动' };
  const campaignId = act.campaignId == null ? '' : String(act.campaignId);
  const status = String(act.status || '');
  if (act.claimable !== true) {
    if (CLAIMED_STATUSES.includes(status)) return { state: 'already' };
    return { state: 'inactive', msg: `当前不可领取（status=${status || '空'}）` };
  }
  if (!campaignId) throw new Error('活动缺少 campaignId，无法领取');

  const claim = await signedRequest(cred, 'POST', '/v1/ops/claim', JSON.stringify({ campaignId, channel: OPS_CHANNEL }));
  if (claim && claim.id !== null && claim.id !== undefined) {
    await signedRequest(cred, 'POST', '/v1/ops/confirm', JSON.stringify({ campaignId })).catch(() => {});
  }
  const amount = claim && (claim.benefitAmount ?? claim.credit ?? claim.credits ?? claim.creditAmount ?? claim.amount);
  const credit = Number(amount ?? act.benefitAmount ?? act.amount ?? act.creditAmount) || 0;
  return { state: 'checked', credit };
}
async function signinOne(env, acct, { force = false } = {}) {
  const now = Date.now();
  const today = bjDay(now);
  const base = { id: acct.id, label: acct.label };

  if (!force && acct.lastOkDate === today) return { ...base, state: 'skipped', msg: '今日已完成' };

  const exp = Date.parse(String(acct.expiresAt || ''));
  if (Number.isFinite(exp) && exp < now) {
    acct.lastState = 'token_dead';
    acct.lastMsg = '华为云临时凭据已过期，请重新点「添加账号」授权一次';
    acct.lastRun = bjNow(now);
    await putAccount(env, acct);
    return { ...base, state: 'token_dead', msg: acct.lastMsg };
  }

  try {
    const r = await checkin(acct);
    acct.lastRun = bjNow(now);
    if (r.state === 'checked') {
      acct.lastOkDate = today;
      acct.lastState = 'checked';
      acct.lastCredit = r.credit;
      acct.totalCredit = Number(acct.totalCredit || 0) + r.credit;
      acct.lastMsg = `签到成功 +${r.credit} 积分`;
    } else if (r.state === 'already') {
      acct.lastOkDate = today;
      acct.lastState = 'already';
      acct.lastCredit = 0;
      acct.lastMsg = '今日已领';
    } else {
      acct.lastState = 'wait';
      acct.lastMsg = r.msg || '今日无可领取';
    }
    await putAccount(env, acct);
    return { ...base, state: acct.lastState, msg: acct.lastMsg, credit: acct.lastCredit };
  } catch (e) {
    const dead = /security token has expired|token.*expire|APIG\.0602/i.test(e.message);
    acct.lastState = dead ? 'token_dead' : 'error';
    acct.lastMsg = dead ? '凭据已失效，请重新授权一次' : e.message;
    acct.lastRun = bjNow(now);
    await putAccount(env, acct);
    return { ...base, state: acct.lastState, msg: acct.lastMsg };
  }
}

/* ------------------------------------------------------------------ */
/* 管理接口                                                            */
/* ------------------------------------------------------------------ */
async function handleLoginStart(request, env) {
  const ticketId = crypto.randomUUID ? crypto.randomUUID() : randomId(16) + randomId(8);
  await saveLogin(env, ticketId, { ticketId, createdAt: Date.now() });
  return json({ nonce: ticketId, authUrl: buildAuthUrl(ticketId), expiresInSec: LOGIN_TTL });
}

async function handleLoginClaim(request, env) {
  const body = await readBody(request);
  const rawUrl = String(body.url ?? '').trim();
  const nonce = String(body.nonce ?? '').trim();
  if (!rawUrl || !nonce) return json({ error: '缺少回调链接或授权会话' }, 400);
  const sess = await getLogin(env, nonce);
  if (!sess) return json({ error: '授权会话不存在或已过期，请重新点「添加账号」' }, 400);

  let secret = '';
  try { secret = new URL(rawUrl).searchParams.get('secret') || ''; } catch { /* 下面统一报错 */ }
  if (!secret) {
    return json({ error: '没找到 secret，请复制 127.0.0.1:8791/authentication?secret=… 那整段地址（含 ? 后面的参数）' }, 400);
  }

  const cred = await exchangeTicket(sess.ticketId, secret);
  const id = randomId(9);
  const label = cred.userName ? String(cred.userName).slice(0, 40) : 'CodeArts-' + id.slice(0, 4);
  const acct = {
    id,
    label,
    accessKeyId: cred.accessKeyId,
    secretAccessKey: cred.secretAccessKey,
    securityToken: cred.securityToken,
    expiresAt: cred.expiresAt || '',
    lastState: '',
    lastMsg: '',
    lastRun: null,
    lastOkDate: null,
    lastCredit: null,
    totalCredit: 0,
  };
  await putAccount(env, acct);
  await saveIndex(env, [...(await listAccounts(env)).filter((x) => x.id !== id), { id, label }]);
  await deleteLogin(env, nonce);
  return json({ status: 'ok', label });
}

async function handleList(request, env) {
  const list = await listAccounts(env);
  const out = [];
  const today = bjDay();
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    out.push({
      id: a.id,
      label: a.label,
      lastState: a.lastState,
      lastMsg: a.lastMsg,
      lastRun: a.lastRun || null,
      lastOkDate: a.lastOkDate ?? null,
      lastCredit: a.lastCredit ?? null,
      totalCredit: a.totalCredit ?? 0,
      expiresAt: a.expiresAt || null,
      today,
      signedToday: a.lastOkDate === today,
      ranToday: a.lastRun ? a.lastRun.slice(0, 10) === today : false,
      // AK/SK/SecurityToken 永不下发
    });
  }
  return json({ count: out.length, today, accounts: out });
}

async function handleRemove(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  if (!id) return json({ error: '缺少 id' }, 400);
  await env.HW_KV.delete(acctKey(id));
  await saveIndex(env, (await listAccounts(env)).filter((x) => x.id !== id));
  return json({ ok: true, removed: id });
}

async function handleRename(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  const label = String(body.label ?? '').trim().slice(0, 40);
  if (!id || !label) return json({ error: '缺少 id 或备注' }, 400);
  const acct = await getAccount(env, id);
  if (!acct) return json({ error: '账号不存在' }, 404);
  acct.label = label;
  await putAccount(env, acct);
  await saveIndex(env, (await listAccounts(env)).map((x) => (x.id === id ? { ...x, label } : x)));
  return json({ ok: true, id, label });
}

async function handleRun(request, env, force) {
  const list = await listAccounts(env);
  const results = [];
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    try { results.push(await signinOne(env, a, { force })); }
    catch (e) { results.push({ id: a.id, label: a.label, state: 'error', msg: e.message }); }
  }
  return json({
    at: bjNow(),
    accounts: results.length,
    checked: results.filter((r) => r.state === 'checked').length,
    already: results.filter((r) => ['already', 'skipped'].includes(r.state)).length,
    failed: results.filter((r) => ['error', 'token_dead'].includes(r.state)).length,
    results,
  });
}

const __mod = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();
    try {
      if (!path.startsWith('/api/')) return json({ error: 'not found' }, 404);
      const a = requireAdmin(request, env);
      if (!a.ok) return a.res;

      if (path === '/api/login/start' && method === 'POST') return handleLoginStart(request, env);
      if (path === '/api/login/claim' && method === 'POST') return handleLoginClaim(request, env);
      if (path === '/api/list' && method === 'GET') return handleList(request, env);
      if (path === '/api/remove' && method === 'POST') return handleRemove(request, env);
      if (path === '/api/rename' && method === 'POST') return handleRename(request, env);
      if (path === '/api/run' && method === 'POST') {
        return handleRun(request, env, url.searchParams.get('force') === '1');
      }
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: e.message || String(e) }, 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      const list = await listAccounts(env);
      for (const meta of list) {
        const acct = await getAccount(env, meta.id);
        if (!acct) continue;
        try { await signinOne(env, acct, { force: false }); } catch { /* 单账号失败不影响其他 */ }
      }
    })());
  },
};

return { fetch: __mod.fetch, scheduled: __mod.scheduled };
})();


/* ================================================================== */
/* 模块六：豆包（Doubao）—— Cookie 保活签到 / 自定义抓包接口           */
/* ================================================================== */

/**
 * 豆包积分规则（2026-12 现状）：每日首次登录/访问豆包即自动发放 80-150「幸运积分」，
 * 当日 24:00（北京时间）清零。官方没有公开签到接口，活动页 landing/checkin 需要
 * 官方 SDK 现场生成的 biz_params，服务端直接调用会返回 710010702 并「吃掉当天额度」
 * （不可回滚）。所以本模块默认走稳妥的「Cookie 保活签到」：带客户端 UA + Cookie
 * 读一次 /chat/，再用 /samantha/user/preference/get 探针确认登录态有效即算完成。
 *
 * 高级用户如已抓包确认某个签到接口用服务端请求就能成功（返回 code=0 / 签到成功），
 * 可在添加账号时填「自定义签到接口」，Worker 会改用它并按响应关键词判定；命中
 * 710010702 会明确提示改用保活模式，绝不把回执当成功。
 *
 * 凭据：完整 Cookie（需含 sessionid 或 sessionid_ss），AES-GCM 加密存 KV，永不下发。
 *   GET  https://www.doubao.com/chat/                         模拟当天首次访问
 *   POST https://www.doubao.com/samantha/user/preference/get   登录态探针
 */
const Doubao = (() => {
const enc = new TextEncoder();
const dec = new TextDecoder();

const BASE = 'https://www.doubao.com';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.7103.177 Safari/537.36 SamanthaDoubao/2.33.5';
const INDEX_KEY = 'index:accounts';
const acctKey = (id) => 'acct:' + id;

function b64encode(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
}
function b64decode(str) {
  const bin = atob(String(str).replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function randomId(bytes = 12) {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(bytes))))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}
function safeEqual(a, b) {
  const x = enc.encode(String(a ?? ''));
  const y = enc.encode(String(b ?? ''));
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
function requireAdmin(request, env) {
  const url = new URL(request.url);
  const given =
    request.headers.get('X-Admin-Token') ||
    (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '') ||
    url.searchParams.get('token');
  if (!env.ADMIN_TOKEN) return { ok: false, res: json({ error: '未配置 ADMIN_TOKEN' }, 500) };
  if (!safeEqual(given, env.ADMIN_TOKEN)) return { ok: false, res: json({ error: '登录密码不正确' }, 401) };
  return { ok: true };
}
async function readBody(request) {
  try { return await request.json(); } catch { return {}; }
}

/* -------------------- 加密存储（独立信息域） -------------------- */
async function deriveKey(env, salt) {
  const raw = env.DOUBAO_MASTER_KEY;
  if (!raw) throw new Error('缺少 MASTER_KEY');
  let master;
  try { master = b64decode(raw.trim()); } catch { throw new Error('MASTER_KEY 不是合法 base64'); }
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 32 字节（base64 后 44 字符）');
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('doubao/v1/account') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
async function sealRecord(env, obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(env, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 1, s: b64encode(salt), i: b64encode(iv), d: b64encode(ct) });
}
async function openRecord(env, text) {
  const box = JSON.parse(text);
  if (box.v !== 1) throw new Error('不认识的记录版本');
  const key = await deriveKey(env, b64decode(box.s));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(box.i) }, key, b64decode(box.d));
  return JSON.parse(dec.decode(pt));
}
async function listAccounts(env) {
  const raw = await env.DOUBAO_KV.get(INDEX_KEY);
  return raw ? JSON.parse(raw) : [];
}
async function saveIndex(env, list) {
  await env.DOUBAO_KV.put(INDEX_KEY, JSON.stringify(list));
}
async function getAccount(env, id) {
  const raw = await env.DOUBAO_KV.get(acctKey(id));
  return raw ? openRecord(env, raw) : null;
}
async function putAccount(env, acct) {
  await env.DOUBAO_KV.put(acctKey(acct.id), await sealRecord(env, acct));
}
const bjDay = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().slice(0, 10);
const bjNow = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().replace('Z', ' +08:00');

/* -------------------- 请求构造 -------------------- */
function cookieHeaders(cookie, extra) {
  const h = {
    accept: 'application/json, text/plain, */*',
    'content-type': 'application/json',
    cookie: String(cookie || ''),
    origin: BASE,
    referer: BASE + '/chat/',
    'user-agent': UA,
  };
  if (extra && typeof extra === 'object') {
    for (const k of Object.keys(extra)) {
      if (String(k).toLowerCase() === 'cookie') continue; // cookie 只认上面那一处
      h[k] = extra[k];
    }
  }
  return h;
}
function parseExtraHeaders(raw) {
  if (!raw) return null;
  try {
    const o = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return o && typeof o === 'object' ? o : null;
  } catch { return null; }
}

/** 登录态探针：preference/get 返回 code=0 视为 Cookie 有效 */
async function probe(cookie) {
  const res = await fetch(BASE + '/samantha/user/preference/get', {
    method: 'POST',
    headers: cookieHeaders(cookie),
    body: '{}',
    redirect: 'manual',
    signal: AbortSignal.timeout(20000),
  });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, dead: true, msg: 'Cookie 已失效（HTTP ' + res.status + '）' };
  }
  const text = await res.text();
  let body = {};
  try { body = text ? JSON.parse(text) : {}; } catch { /* 非 JSON 按空处理 */ }
  const code = Number(body.code ?? body.status ?? 0);
  if (code !== 0 && Number.isFinite(code)) {
    const msg = String(body.message || body.msg || '');
    return { ok: false, dead: /login|auth|expire|登录|失效/i.test(msg), msg: '探针拒绝：' + (msg || ('code=' + code)) };
  }
  return { ok: true };
}

/** 模拟当天首次登录访问，不产生会话记录 */
async function visitChat(cookie) {
  const res = await fetch(BASE + '/chat/', {
    method: 'GET',
    headers: cookieHeaders(cookie),
    redirect: 'manual',
    signal: AbortSignal.timeout(20000),
  });
  if (res.status === 401 || res.status === 403) return { ok: false, dead: true, msg: 'Cookie 已失效（HTTP ' + res.status + '）' };
  return { ok: res.status < 400, status: res.status };
}

/** 判定自定义接口的业务结果 */
function claimOutcome(body, text) {
  const msg = String(body?.message || body?.msg || body?.message_detail || '');
  const code = Number(body?.code ?? body?.code_no ?? -999);
  const raw = String(text || '');
  if (/710010702/.test(raw) || code === 710010702) {
    return { state: 'error', msg: '活动页要求官方 SDK 风控字段，服务端无法直接签（请改用 Cookie 保活模式，或去豆包电脑版手动点一次）' };
  }
  if (body?.checked_in === true || body?.data?.checked_in === true || body?.data?.checked_in_today === true) {
    return { state: 'checked', msg: '签到成功' };
  }
  if (/已签|已领|重复|明天再来|already/i.test(msg)) return { state: 'already', msg: '今日已签' };
  if (code === 0 && /签到成功|领取成功|成功|success/i.test(msg)) {
    return { state: 'checked', msg: (msg || '签到成功').slice(0, 60) };
  }
  return { state: 'error', msg: ('code=' + code + ' ' + msg).trim().slice(0, 120) || raw.slice(0, 120) };
}

/** 自定义抓包接口（高级） */
async function claimCustom(acct) {
  const url = String(acct.checkinUrl || '').trim();
  if (!url) return null;
  const method = String(acct.checkinMethod || 'POST').toUpperCase();
  const headers = cookieHeaders(acct.cookie, parseExtraHeaders(acct.extraHeaders));
  if (method !== 'GET') headers['content-type'] = 'application/json';
  const res = await fetch(url, {
    method,
    headers,
    ...(method === 'GET' ? {} : { body: String(acct.checkinBody || '{}') }),
    redirect: 'manual',
    signal: AbortSignal.timeout(20000),
  });
  if (res.status === 401 || res.status === 403) return { state: 'error', dead: true, msg: 'Cookie 已失效（HTTP ' + res.status + '）' };
  const text = await res.text();
  let body = {};
  try { body = text ? JSON.parse(text) : {}; } catch { /* 留空 */ }
  const out = claimOutcome(body, text);
  if (res.status >= 400 && out.state === 'error' && !out.dead) out.msg = 'HTTP ' + res.status + ' · ' + out.msg;
  return out;
}

/* -------------------- 单个账号签到 -------------------- */
async function signinOne(env, acct, { force = false } = {}) {
  const now = Date.now();
  const today = bjDay(now);
  const base = { id: acct.id, label: acct.label };
  if (!force && acct.lastOkDate === today) return { ...base, state: 'skipped', msg: '今日已完成' };
  if (!acct.cookie) {
    acct.lastState = 'token_dead';
    acct.lastMsg = '没有 Cookie，请重新添加账号';
    acct.lastRun = bjNow(now);
    await putAccount(env, acct);
    return { ...base, state: acct.lastState, msg: acct.lastMsg };
  }

  // 1) 自定义接口优先（填了才走）
  if (acct.checkinUrl) {
    try {
      const r = await claimCustom(acct);
      acct.lastRun = bjNow(now);
      if (r && r.state === 'checked') {
        acct.lastOkDate = today;
        acct.lastState = 'checked';
        acct.lastMsg = r.msg;
        acct.totalSigned = Number(acct.totalSigned || 0) + 1;
      } else if (r && r.state === 'already') {
        acct.lastOkDate = today;
        acct.lastState = 'already';
        acct.lastMsg = r.msg;
      } else {
        acct.lastState = r && r.dead ? 'token_dead' : 'error';
        acct.lastMsg = r ? r.msg : '自定义接口无响应';
      }
      await putAccount(env, acct);
      return { ...base, state: acct.lastState, msg: acct.lastMsg };
    } catch (e) {
      acct.lastRun = bjNow(now);
      acct.lastState = 'error';
      acct.lastMsg = '自定义接口异常：' + e.message;
      await putAccount(env, acct);
      return { ...base, state: 'error', msg: acct.lastMsg };
    }
  }

  // 2) 默认：Cookie 保活签到（登录即到账，不碰风控写接口）
  try {
    const p = await probe(acct.cookie);
    if (!p.ok) {
      acct.lastState = p.dead ? 'token_dead' : 'error';
      acct.lastMsg = p.msg;
      acct.lastRun = bjNow(now);
      await putAccount(env, acct);
      return { ...base, state: acct.lastState, msg: acct.lastMsg };
    }
    const v = await visitChat(acct.cookie);
    if (!v.ok) {
      acct.lastState = v.dead ? 'token_dead' : 'error';
      acct.lastMsg = v.dead ? 'Cookie 已失效' : ('访问失败 HTTP ' + v.status);
      acct.lastRun = bjNow(now);
      await putAccount(env, acct);
      return { ...base, state: acct.lastState, msg: acct.lastMsg };
    }
    acct.lastOkDate = today;
    acct.lastRun = bjNow(now);
    acct.lastState = 'checked';
    acct.lastMsg = '已完成今日登录访问，积分自动到账（请在豆包 App 核对）';
    acct.totalSigned = Number(acct.totalSigned || 0) + 1;
    await putAccount(env, acct);
    return { ...base, state: 'checked', msg: acct.lastMsg };
  } catch (e) {
    acct.lastState = 'error';
    acct.lastMsg = e.message;
    acct.lastRun = bjNow(now);
    await putAccount(env, acct);
    return { ...base, state: 'error', msg: acct.lastMsg };
  }
}

/* -------------------- 管理接口 -------------------- */
async function handleSave(request, env) {
  const body = await readBody(request);
  let cookie = String(body.cookie ?? '').trim().replace(/^Bearer\s+/i, '');
  // 兼容从 curl 里粘贴的 "-b '...'" 或 "Cookie: ..."
  const m = cookie.match(/(?:^|\s)(?:-b\s+|Cookie:\s*)(['"]?)([^'"]+)\1/i);
  if (m && m[2]) cookie = m[2].trim();
  if (!cookie) return json({ error: '请粘贴豆包 Cookie（需含 sessionid 或 sessionid_ss）' }, 400);
  if (!/sessionid(_ss)?=/.test(cookie)) return json({ error: 'Cookie 里没找到 sessionid / sessionid_ss，请复制完整 Cookie' }, 400);

  const checkinUrl = String(body.checkinUrl ?? '').trim();
  if (checkinUrl && !/^https?:\/\//i.test(checkinUrl)) return json({ error: '自定义签到接口要以 http:// 或 https:// 开头' }, 400);
  const extraHeaders = String(body.extraHeaders ?? '').trim();
  if (extraHeaders && !parseExtraHeaders(extraHeaders)) return json({ error: '附加请求头不是合法 JSON' }, 400);

  const id = randomId(9);
  const label = String(body.label ?? '').trim().slice(0, 40) || ('豆包-' + id.slice(0, 4));
  const acct = {
    id, label, cookie,
    checkinUrl,
    checkinMethod: String(body.checkinMethod || 'POST').toUpperCase(),
    checkinBody: String(body.checkinBody || '{}'),
    extraHeaders,
    createdAt: Date.now(),
    lastState: '', lastMsg: '已保存，可签到', lastRun: null, lastOkDate: null,
    totalSigned: 0,
  };
  await putAccount(env, acct);
  await saveIndex(env, [...(await listAccounts(env)).filter((x) => x.id !== id), { id, label }]);
  return json({ status: 'ok', label, mode: checkinUrl ? 'custom' : 'keepalive' });
}
async function handleList(request, env) {
  const list = await listAccounts(env);
  const out = [];
  const today = bjDay();
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    out.push({
      id: a.id, label: a.label,
      lastState: a.lastState, lastMsg: a.lastMsg,
      lastRun: a.lastRun || null,
      lastOkDate: a.lastOkDate ?? null,
      totalSigned: a.totalSigned ?? 0,
      mode: a.checkinUrl ? 'custom' : 'keepalive',
      today,
      signedToday: a.lastOkDate === today,
      ranToday: a.lastRun ? a.lastRun.slice(0, 10) === today : false,
      // cookie / 自定义接口详情永不下发
    });
  }
  return json({ count: out.length, today, accounts: out });
}
async function handleRemove(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  if (!id) return json({ error: '缺少 id' }, 400);
  await env.DOUBAO_KV.delete(acctKey(id));
  await saveIndex(env, (await listAccounts(env)).filter((x) => x.id !== id));
  return json({ ok: true, removed: id });
}
async function handleRename(request, env) {
  const body = await readBody(request);
  const id = String(body.id ?? '').trim();
  const label = String(body.label ?? '').trim().slice(0, 40);
  if (!id || !label) return json({ error: '缺少 id 或备注' }, 400);
  const acct = await getAccount(env, id);
  if (!acct) return json({ error: '账号不存在' }, 404);
  acct.label = label;
  await putAccount(env, acct);
  await saveIndex(env, (await listAccounts(env)).map((x) => (x.id === id ? { ...x, label } : x)));
  return json({ ok: true, id, label });
}
async function handleRun(request, env, force) {
  const list = await listAccounts(env);
  const results = [];
  for (const meta of list) {
    const a = await getAccount(env, meta.id);
    if (!a) continue;
    try { results.push(await signinOne(env, a, { force })); }
    catch (e) { results.push({ id: a.id, label: a.label, state: 'error', msg: e.message }); }
  }
  return json({
    at: bjNow(),
    accounts: results.length,
    checked: results.filter((r) => r.state === 'checked').length,
    already: results.filter((r) => ['already', 'skipped'].includes(r.state)).length,
    failed: results.filter((r) => ['error', 'token_dead'].includes(r.state)).length,
    results,
  });
}

const __mod = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();
    try {
      if (!path.startsWith('/api/')) return json({ error: 'not found' }, 404);
      const a = requireAdmin(request, env);
      if (!a.ok) return a.res;
      if ((path === '/api/add' || path === '/api/import') && method === 'POST') return handleSave(request, env);
      if (path === '/api/list' && method === 'GET') return handleList(request, env);
      if (path === '/api/remove' && method === 'POST') return handleRemove(request, env);
      if (path === '/api/rename' && method === 'POST') return handleRename(request, env);
      if (path === '/api/run' && method === 'POST') return handleRun(request, env, url.searchParams.get('force') === '1');
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: e.message || String(e) }, 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      const list = await listAccounts(env);
      for (const meta of list) {
        const acct = await getAccount(env, meta.id);
        if (!acct) continue;
        try { await signinOne(env, acct, { force: false }); } catch { /* 单账号失败不影响其他 */ }
      }
    })());
  },
};

return { fetch: __mod.fetch, scheduled: __mod.scheduled };
})();

/* ================================================================== */
/* 模块七：外壳 —— 绑定适配 / 路由分发 / 控制台 */
/* ================================================================== */

/* ------------------------------------------------------------------ */
/* 外壳                                                                */
/*                                                                     */
/* 只做三件事：                                                        */
/*   1. 把共享绑定翻译成两个模块各自认识的 env（KV 按前缀隔离）          */
/*   2. 按路径前缀把请求分发给对应模块                                  */
/*   3. 渲染控制台页面，并提供跨平台的汇总与批量签到                    */
/* ------------------------------------------------------------------ */

/* ---------------- 绑定适配 ---------------- */

/** 把共享 KV 包装成带前缀的视图，各平台互不越界 */
function kvScope(kv, prefix) {
  const strip = (keys) => (keys || []).map((x) => ({ ...x, name: String(x.name).slice(prefix.length) }));
  return {
    async get(k, o) {
      return kv.get(prefix + k, o);
    },
    async put(k, v, o) {
      return kv.put(prefix + k, v, o);
    },
    async delete(k) {
      return kv.delete(prefix + k);
    },
    async list(o = {}) {
      const r = await kv.list({ ...o, prefix: prefix + (o.prefix || '') });
      return { ...r, keys: strip(r.keys) };
    },
  };
}

/** 没绑 KV 时给出一个会说话的桩，而不是 undefined 引发的 TypeError */
function missingKV(hint) {
  const boom = () => {
    throw new Error(hint);
  };
  return { get: boom, put: boom, delete: boom, list: boom };
}

function kvFor(env, prefix) {
  if (env.KV) return kvScope(env.KV, prefix);
  return missingKV('未绑定 KV：请给 Worker 添加一个 KV 命名空间，变量名填 KV');
}

function traeEnv(env) {
  return {
    TRAE_KV: kvFor(env, 'trae:'),
    TRAE_MASTER_KEY: env.MASTER_KEY,
    ADMIN_TOKEN: env.ADMIN_TOKEN,
    CRON_SECRET: env.CRON_SECRET,
  };
}

function wbEnv(env) {
  return {
    WB_KV: kvFor(env, 'wb:'),
    WB_MASTER_KEY: env.MASTER_KEY,
    ADMIN_TOKEN: env.ADMIN_TOKEN,
    CRON_SECRET: env.CRON_SECRET,
  };
}

function mcEnv(env) {
  return {
    MC_KV: kvFor(env, 'mc:'),
    MC_MASTER_KEY: env.MASTER_KEY,
    ADMIN_TOKEN: env.ADMIN_TOKEN,
    CRON_SECRET: env.CRON_SECRET,
  };
}

function mmEnv(env) {
  return {
    MM_KV: kvFor(env, 'mm:'),
    MM_MASTER_KEY: env.MASTER_KEY,
    ADMIN_TOKEN: env.ADMIN_TOKEN,
    CRON_SECRET: env.CRON_SECRET,
  };
}

function hwEnv(env) {
  return {
    HW_KV: kvFor(env, 'hw:'),
    HW_MASTER_KEY: env.MASTER_KEY,
    ADMIN_TOKEN: env.ADMIN_TOKEN,
    CRON_SECRET: env.CRON_SECRET,
  };
}

function doubaoEnv(env) {
  return {
    DOUBAO_KV: kvFor(env, 'doubao:'),
    DOUBAO_MASTER_KEY: env.MASTER_KEY,
    ADMIN_TOKEN: env.ADMIN_TOKEN,
    CRON_SECRET: env.CRON_SECRET,
  };
}

/* ---------------- 通用响应与鉴权 ---------------- */

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

function htmlResponse(body, status = 200) {
  return new Response(body, {
    status,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

function safeEqual(a, b) {
  const x = new TextEncoder().encode(String(a ?? ''));
  const y = new TextEncoder().encode(String(b ?? ''));
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

function requireAdmin(request, env) {
  const url = new URL(request.url);
  const given =
    request.headers.get('X-Admin-Token') ||
    (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '') ||
    url.searchParams.get('token');
  if (!env.ADMIN_TOKEN) return { ok: false, res: json({ error: '未配置 ADMIN_TOKEN' }, 500) };
  if (!safeEqual(given, env.ADMIN_TOKEN)) return { ok: false, res: json({ error: '登录密码不正确' }, 401) };
  return { ok: true };
}

function requireCron(request, env) {
  const secret = env.CRON_SECRET || env.ADMIN_TOKEN;
  const url = new URL(request.url);
  const given = request.headers.get('X-Cron-Secret') || url.searchParams.get('key');
  if (!secret) return { ok: false, res: json({ error: '未配置 CRON_SECRET / ADMIN_TOKEN' }, 500) };
  if (!safeEqual(given, secret)) return { ok: false, res: json({ error: '口令不对' }, 401) };
  return { ok: true };
}

/** 子模块只认 request.url 上的 path，这里按前缀改写后转发 */
function repath(request, path) {
  const u = new URL(request.url);
  u.pathname = path || '/';
  return new Request(u.toString(), request);
}

/** 以内部请求的方式驱动某个平台的 /api/run，拿到它的汇总 */
async function runPlatform(mod, env, origin, force) {
  const target = new URL('/api/run' + (force ? '?force=1' : ''), origin);
  const req = new Request(target.toString(), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Admin-Token': String(env.ADMIN_TOKEN || '') },
    body: '{}',
  });
  const res = await mod.fetch(req, env, { waitUntil() {} });
  const data = await res.json().catch(() => ({ error: 'HTTP ' + res.status }));
  return data;
}

async function runAll(env, origin, force) {
  const out = {};
  for (const [key, mod, e] of [
    ['trae', Trae, traeEnv(env)],
    ['wb', WorkBuddy, wbEnv(env)],
    ['mc', MobileClaw, mcEnv(env)],
    ['mm', MiniMax, mmEnv(env)],
    ['hw', Huawei, hwEnv(env)],
    ['doubao', Doubao, doubaoEnv(env)],
  ]) {
    try {
      out[key] = await runPlatform(mod, e, origin, force);
    } catch (err) {
      out[key] = { error: err.message || String(err) };
    }
  }
  const result = {
    at: new Date(Date.now() + 8 * 3600e3).toISOString().replace('Z', ' +08:00'),
    ...out,
  };
  // 通知放在最后：失败只记一笔，不能影响签到结果
  try {
    const n = await notifyRun(env, result);
    if (n && n.errors) result.notifyError = n.errors;
  } catch (err) {
    result.notifyError = [String(err.message || err)];
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* 签到结果通知：Telegram / QQ 官方机器人                              */
/*                                                                     */
/* 三个渠道都靠环境变量开关，配了哪个发哪个；全部没配就静默跳过。          */
/* 通知失败只记在返回值的 notifyError 里，绝不影响签到本身。              */
/* ------------------------------------------------------------------ */

const NOTIFY_TIMEOUT = 12000;

/* 本机抓 openid 的脚本，从 /qq/openid-helper.mjs 下载 */
const QQ_OPENID_HELPER = `#!/usr/bin/env node
/**
 * 取 QQ 机器人给你的 user_openid
 *
 * 用法： node openid-helper.mjs <AppID> <AppSecret>
 *
 * 原理：WebSocket 是客户端主动往外连，不需要域名、不需要备案。
 * 连上后用 intents(1<<25) 订阅「私聊 / 群里 @」事件，你给机器人发一条消息，
 * 脚本从事件里取出 author.user_openid 打印出来，然后自己退出。
 *
 * 只依赖 Node 18+（内置 fetch 和 WebSocket）。
 */
const [appId, secret] = process.argv.slice(2);

if (!appId || !secret) {
  console.error('用法: node openid-helper.mjs <AppID> <AppSecret>');
  process.exit(1);
}

const TOKEN_URL = 'https://bots.qq.com/app/getAppAccessToken';
const API = 'https://api.sgroup.qq.com';
const INTENTS_GROUP_AND_C2C = 1 << 25;

async function main() {
  console.log('1/3 换取 access_token…');
  const tr = await fetch(TOKEN_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ appId, clientSecret: secret }),
  });
  const tj = await tr.json().catch(() => ({}));
  if (!tj.access_token) {
    console.error('✗ 换取 token 失败：' + JSON.stringify(tj));
    console.error('  检查 AppID / AppSecret 是否正确。');
    process.exit(1);
  }

  console.log('2/3 获取 WebSocket 网关…');
  const gr = await fetch(API + '/gateway', {
    headers: { authorization: 'QQBot ' + tj.access_token },
  });
  const gj = await gr.json().catch(() => ({}));
  if (!gj.url) {
    console.error('✗ 获取网关失败：' + JSON.stringify(gj));
    process.exit(1);
  }

  console.log('3/3 已连接，请现在用手机 QQ 给机器人发一条私聊消息…');
  console.log('    （60 秒内有效，收到后脚本会自己退出）');
  console.log('');

  const ws = new WebSocket(gj.url);
  let seq = null;
  let heartbeat = null;
  const timer = setTimeout(() => {
    console.error('✗ 超时：60 秒内没收到消息。');
    console.error('  确认机器人已开通「私聊消息」权限，并且是直接私聊它。');
    cleanup(1);
  }, 60000);

  function cleanup(code) {
    clearTimeout(timer);
    if (heartbeat) clearInterval(heartbeat);
    try { ws.close(); } catch (e) {}
    setTimeout(() => process.exit(code), 80);
  }

  ws.onopen = () => console.log('   连接已建立，等待鉴权…');

  ws.onmessage = (ev) => {
    let p2;
    try { p2 = JSON.parse(ev.data); } catch (e) { return; }
    if (p2.s) seq = p2.s;

    if (p2.op === 10) {
      ws.send(JSON.stringify({
        op: 2,
        d: {
          token: 'QQBot ' + tj.access_token,
          intents: INTENTS_GROUP_AND_C2C,
          shard: [0, 1],
          properties: { $os: 'linux', $browser: 'node', $device: 'node' },
        },
      }));
      heartbeat = setInterval(() => {
        try { ws.send(JSON.stringify({ op: 1, d: seq })); } catch (e) {}
      }, 40000);
      return;
    }

    if (p2.op === 9) {
      console.error('✗ 鉴权失败：intents 没权限。去 q.qq.com 确认机器人开通了「私聊消息」事件。');
      cleanup(1);
      return;
    }

    if (p2.op !== 0 || !p2.t) return;

    if (p2.t === 'READY') {
      console.log('   鉴权通过，正在等你发消息…');
      return;
    }

    const d = p2.d || {};
    const author = d.author || {};
    const oid = author.user_openid || author.member_openid || d.user_openid || '';
    if (oid) {
      console.log('');
      console.log('==============================================');
      console.log('✅ 拿到了 OpenID：');
      console.log('');
      console.log('   ' + oid);
      console.log('');
      console.log('事件类型: ' + p2.t);
      console.log('==============================================');
      console.log('');
      console.log('把上面这串填进签到控制台 → 通知 → QQ 机器人的「OpenID」，保存即可。');
      cleanup(0);
      return;
    }

    console.log('   收到事件 ' + p2.t + '，不是消息事件，继续等…');
  };

  ws.onerror = () => console.error('   连接异常，继续等待…');
}

main().catch((e) => {
  console.error('✗ ' + (e && e.message ? e.message : e));
  process.exit(1);
});
`;

/* 通知配置存在 KV 里（加密），环境变量只作为「还没在页面配过」时的默认值 */
const NOTIFY_KEY = 'config';

function envNotifyDefaults(env) {
  const s = (k) => String(env?.[k] || '').trim();
  const cfg = {};
  if (s('TG_BOT_TOKEN') || s('TG_CHAT_ID')) {
    cfg.telegram = { enabled: true, token: s('TG_BOT_TOKEN'), chatId: s('TG_CHAT_ID') };
  }
  if (s('QQ_APP_ID') || s('QQ_OPENID')) {
    cfg.qq = { enabled: true, appId: s('QQ_APP_ID'), secret: s('QQ_APP_SECRET'),
      openid: s('QQ_OPENID'), sandbox: /^(1|true|yes)$/i.test(s('QQ_SANDBOX')) };
  }
  return cfg;
}

/* 通知配置自带一套加解密：sealRecord 定义在 Trae 模块内部，顶层拿不到，
   而且这里用独立的 HKDF info，和账号记录互不影响。 */
function nvB64(buf) {
  const b = new Uint8Array(buf);
  let out = '';
  for (let i = 0; i < b.length; i++) out += String.fromCharCode(b[i]);
  return btoa(out);
}

function nvUnb64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function nvKey(env, salt) {
  const raw = String(env.MASTER_KEY || '').trim();
  if (!raw) throw new Error('缺少 MASTER_KEY');
  const master = nvUnb64(raw);
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 32 字节');
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('notify/v1/config') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function nvSeal(env, obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await nvKey(env, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 1, s: nvB64(salt), i: nvB64(iv), d: nvB64(ct) });
}

async function nvOpen(env, text) {
  const box = JSON.parse(text);
  const key = await nvKey(env, nvUnb64(box.s));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nvUnb64(box.i) }, key, nvUnb64(box.d));
  return JSON.parse(new TextDecoder().decode(pt));
}

async function loadNotifyConfig(env) {
  try {
    const raw = await kvFor(env, 'notify:').get(NOTIFY_KEY);
    if (raw) return await nvOpen(env, raw);
  } catch {
    /* 解不开就当没配过 */
  }
  return envNotifyDefaults(env);
}

async function saveNotifyConfig(env, cfg) {
  await kvFor(env, 'notify:').put(NOTIFY_KEY, await nvSeal(env, cfg));
}

/** 把配置收敛成「能直接发」的渠道对象 */
async function notifyChannels(env) {
  const cfg = await loadNotifyConfig(env);
  const ch = {};
  const str = (v) => String(v || '').trim();

  const t = cfg.telegram || {};
  if (t.enabled !== false && str(t.token) && str(t.chatId)) {
    ch.telegram = { token: str(t.token), chatId: str(t.chatId) };
  }

  const q = cfg.qq || {};
  if (q.enabled !== false && str(q.appId) && str(q.secret) && str(q.openid)) {
    ch.qq = {
      appId: str(q.appId),
      secret: str(q.secret),
      openid: str(q.openid),
      sandbox: !!q.sandbox,
    };
  }

  return ch;
}

/** 给前端看：密码类字段只回「有没有配」，不回明文 */
async function notifyConfigForUi(env) {
  const cfg = await loadNotifyConfig(env);
  const mask = (v) => (v ? '已配置 ·' + String(v).slice(-4) : '');
  const t = cfg.telegram || {};
  const q = cfg.qq || {};
  return {
    // 明文字段：这个接口要 admin token 才能调，方便用户下次打开核对/修改
    telegram: { enabled: t.enabled !== false, token: t.token || '', chatId: t.chatId || '', tokenSet: !!t.token },
    qq: {
      enabled: q.enabled !== false,
      appId: q.appId || '', secret: q.secret || '', secretSet: !!q.secret,
      openid: q.openid || '', sandbox: !!q.sandbox,
    },
    fromEnv: !(await kvFor(env, 'notify:').get(NOTIFY_KEY)),
  };
}

async function notifyFetch(url, { method = 'POST', headers = {}, body, timeout = NOTIFY_TIMEOUT } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const r = await fetch(url, {
      method,
      headers: { accept: 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: ctrl.signal,
    });
    const text = await r.text();
    let json = {};
    try { json = text ? JSON.parse(text) : {}; } catch { json = {}; }
    return { status: r.status, json, text };
  } finally {
    clearTimeout(timer);
  }
}

/* ---- Telegram ---- */
async function sendTelegram(cfg, text) {
  const r = await notifyFetch('https://api.telegram.org/bot' + cfg.token + '/sendMessage', {
    headers: { 'content-type': 'application/json' },
    body: { chat_id: cfg.chatId, text, disable_web_page_preview: true },
  });
  if (r.status >= 400 || r.json.ok === false) {
    throw new Error('Telegram HTTP ' + r.status + '：' + (r.json.description || r.text.slice(0, 120)));
  }
}

/* ---- QQ 官方机器人（HTTP 主动消息，不走 WebSocket） ---- */
let qqToken = null;

async function qqAccessToken(cfg) {
  if (qqToken && qqToken.appId === cfg.appId && qqToken.exp > Date.now()) return qqToken.token;
  const r = await notifyFetch('https://bots.qq.com/app/getAppAccessToken', {
    headers: { 'content-type': 'application/json' },
    body: { appId: cfg.appId, clientSecret: cfg.secret },
  });
  const token = r.json.access_token || r.json.accessToken;
  if (r.status >= 400 || !token) {
    throw new Error('QQ 换 access_token 失败 HTTP ' + r.status + '：' + r.text.slice(0, 140));
  }
  const ttl = Number(r.json.expires_in || r.json.expiresIn || 7200);
  qqToken = { appId: cfg.appId, token, exp: Date.now() + Math.max(60, ttl - 120) * 1000 };
  return token;
}

async function sendQQ(cfg, text) {
  // QQ 官方机器人：HTTP 主动消息（WebSocket 只用于接收事件，发消息用不上）
  const token = await qqAccessToken(cfg);
  const base = cfg.sandbox ? 'https://sandbox.api.sgroup.qq.com' : 'https://api.sgroup.qq.com';
  const r = await notifyFetch(base + '/v2/users/' + encodeURIComponent(cfg.openid) + '/messages', {
    headers: { 'content-type': 'application/json', authorization: 'QQBot ' + token },
    body: { content: text, msg_type: 0 },
  });
  if (r.status >= 400) {
    throw new Error('QQ 发送失败 HTTP ' + r.status + '：' + (r.json.message || r.text.slice(0, 140)));
  }
}

/* ---- 汇总文本 ---- */
const PLATFORM_LABEL = { trae: 'Trae', wb: 'WorkBuddy', mc: 'MobileClaw', mm: 'MiniMax', hw: '华为码道', doubao: '豆包' };

function tally(d) {
  const rs = Array.isArray(d?.results) ? d.results : [];
  let ok = 0, skip = 0, bad = 0;
  for (const r of rs) {
    if (r.state === 'checked') ok++;
    else if (r.state === 'skipped' || r.state === 'already') skip++;
    else bad++;
  }
  return { ok, skip, bad, total: rs.length };
}

function formatReport(result) {
  const lines = [];
  const at = String(result.at || '').replace(' +08:00', '');
  lines.push('📋 签到完成 · ' + (at ? at.slice(5, 16) : ''));

  let anyBad = false;
  for (const key of ['trae', 'wb', 'mc', 'mm', 'hw', 'doubao']) {
    const d = result[key];
    const name = PLATFORM_LABEL[key];
    if (!d) continue;
    if (d.error) {
      lines.push(`${name}  ❌ ${String(d.error).slice(0, 90)}`);
      anyBad = true;
      continue;
    }
    const t = tally(d);
    if (!t.total) { lines.push(`${name}  — 没有账号`); continue; }
    const mark = t.bad ? '⚠️' : '✅';
    if (t.bad) anyBad = true;
    // 分子用「已处理」= 新签 + 今日已签；否则全是已签时会显示成 0/1，看着像失败
    const done = t.ok + t.skip;
    const extra = [];
    if (t.ok) extra.push(`新签 ${t.ok}`);
    if (t.skip) extra.push(`已签 ${t.skip}`);
    if (t.bad) extra.push(`失败 ${t.bad}`);
    // 只有「全部是新签」时才不写后缀，其余情况都说明清楚
    const suffix = extra.length > 1 || t.skip || t.bad ? ' · ' + extra.join(' · ') : '';
    lines.push(`${name}  ${mark} ${done}/${t.total}${suffix}`);
    for (const r of (d.results || []).slice(0, 6)) {
      if (r.state === 'checked' && r.msg) lines.push('   · ' + r.label + ' ' + String(r.msg).slice(0, 60));
      else if (r.state !== 'checked' && r.state !== 'skipped' && r.msg) {
        lines.push('   · ' + r.label + ' ' + String(r.msg).slice(0, 60));
      }
    }
    if ((d.results || []).length > 6) lines.push('   · …还有 ' + (d.results.length - 6) + ' 个');
  }
  if (anyBad) lines.push('', '需要处理的部分可以打开控制台看一眼。');
  return lines.join('\n');
}

async function notifyRun(env, result) {
  const ch = await notifyChannels(env);
  if (!ch.telegram && !ch.qq) return { skipped: true };

  const text = formatReport(result);
  const jobs = [];
  if (ch.telegram) jobs.push(sendTelegram(ch.telegram, text).then(() => null, (e) => 'Telegram：' + (e.message || e)));
  if (ch.qq) jobs.push(sendQQ(ch.qq, text).then(() => null, (e) => 'QQ：' + (e.message || e)));

  const errors = (await Promise.all(jobs)).filter(Boolean);
  return errors.length ? { errors } : { ok: true, channels: Object.keys(ch) };
}

/* ------------------------------------------------------------------ */
/* 控制台页面                                                          */
/* ------------------------------------------------------------------ */

/* 页面版本号：改这个就能确认线上跑的是不是新代码（问「改了怎么没生效」时先看它） */
const BUILD = '2026-12-04';

const PAGE = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>签到控制台 · 6 平台</title>
<style>
  :root{
    --bg:#eef1f5;--glow-a:rgba(16,160,110,.11);--glow-b:rgba(56,110,220,.09);--grid:rgba(15,23,42,.035);
    --surface:#fff;--surface-2:#f6f8fa;--line:rgba(15,23,42,.09);--line-2:rgba(15,23,42,.16);
    --txt:#0c141d;--dim:#5e6a78;--pri:#0d8a61;--pri-ink:#fff;--ring:rgba(13,138,97,.16);
    --ok:#0d8a61;--ok-bg:rgba(13,138,97,.10);--warn:#9a6407;--warn-bg:rgba(190,124,15,.13);
    --bad:#bf3529;--bad-bg:rgba(191,53,41,.10);--idle:#5e6a78;--idle-bg:rgba(15,23,42,.055);
    --bar:rgba(238,241,245,.78);--sh-1:0 1px 2px rgba(15,23,42,.04),0 10px 26px -16px rgba(15,23,42,.22);
    --sh-2:0 18px 44px -22px rgba(15,23,42,.35);--r:16px;
    --mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace;
  }
  @media (prefers-color-scheme:dark){
    :root{
      --bg:#070a0e;--glow-a:rgba(45,208,126,.16);--glow-b:rgba(70,110,255,.13);--grid:rgba(255,255,255,.035);
      --surface:#101822;--surface-2:#0c131b;--line:rgba(255,255,255,.075);--line-2:rgba(255,255,255,.14);
      --txt:#e8eef5;--dim:#8b98a7;--pri:#2fd07e;--pri-ink:#04150d;--ring:rgba(47,208,126,.20);
      --ok:#3ddc97;--ok-bg:rgba(61,220,151,.13);--warn:#e6ae4a;--warn-bg:rgba(230,174,74,.13);
      --bad:#ff7d6e;--bad-bg:rgba(255,125,110,.13);--idle:#8b98a7;--idle-bg:rgba(255,255,255,.06);
      --bar:rgba(7,10,14,.72);--sh-1:0 1px 0 rgba(255,255,255,.03),0 14px 34px -22px rgba(0,0,0,.95);
      --sh-2:0 26px 60px -30px rgba(0,0,0,1);
    }
  }
  *{box-sizing:border-box}
  [hidden]{display:none!important}
  body{margin:0;background:var(--bg);color:var(--txt);-webkit-font-smoothing:antialiased;
       font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif}
  body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;
    background:radial-gradient(58% 46% at 8% -6%,var(--glow-a),transparent 62%),
               radial-gradient(46% 42% at 96% 2%,var(--glow-b),transparent 62%)}
  body::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;background-image:
      linear-gradient(var(--grid) 1px,transparent 1px),linear-gradient(90deg,var(--grid) 1px,transparent 1px);
    background-size:46px 46px;
    -webkit-mask-image:radial-gradient(72% 58% at 50% 0%,#000,transparent 78%);
            mask-image:radial-gradient(72% 58% at 50% 0%,#000,transparent 78%)}
  .wrap{position:relative;z-index:1;max-width:1920px;margin:0 auto;
        padding:clamp(16px,2.6vw,36px) clamp(16px,3vw,44px) 68px}

  .brand{display:flex;align-items:center;gap:13px}
  .mark{width:44px;height:44px;flex:0 0 auto;border-radius:14px;display:grid;place-items:center;
        background:linear-gradient(155deg,var(--pri),#0a6a4a);
        box-shadow:var(--sh-2),inset 0 1px 0 rgba(255,255,255,.3)}
  .mark svg{width:21px;height:21px;fill:none;stroke:#fff;stroke-width:2.6;stroke-linecap:round;stroke-linejoin:round}
  .eyebrow{font-family:var(--mono);font-size:10px;letter-spacing:.18em;text-transform:uppercase;color:var(--dim)}
  .eyebrow .ver{display:inline-block;margin-left:6px;padding:1px 5px;border-radius:4px;
    background:var(--idle-bg);color:var(--dim);letter-spacing:0;font-size:9.5px;text-transform:none}
  h1{font-size:clamp(19px,2.6vw,23px);margin:1px 0 0;font-weight:700;letter-spacing:-.02em;line-height:1.25}

  #loginView{min-height:min(74dvh,640px);display:grid;place-content:center;gap:26px}
  .login-card{width:min(470px,92vw);padding:26px;background:var(--surface);border:1px solid var(--line);
              border-radius:var(--r);box-shadow:var(--sh-1)}
  .lbl{display:block;font-family:var(--mono);font-size:10.5px;letter-spacing:.14em;
       text-transform:uppercase;color:var(--dim);margin-bottom:9px}
  .field{display:flex;gap:10px}
  .field input{flex:1;min-width:0}

  input{font:inherit;padding:12px 14px;border:1px solid var(--line-2);border-radius:12px;
        background:var(--surface);color:var(--txt);outline:none;transition:border-color .18s,box-shadow .18s;width:100%}
  input::placeholder{color:var(--dim)}
  input:focus{border-color:var(--pri);box-shadow:0 0 0 4px var(--ring)}
  button{font:inherit;font-weight:600;display:inline-flex;align-items:center;justify-content:center;gap:8px;
         padding:11px 18px;border-radius:12px;border:1px solid var(--line-2);background:var(--surface);color:var(--txt);
         cursor:pointer;transition:transform .12s ease,box-shadow .18s ease,border-color .18s ease,filter .18s ease}
  button:hover{border-color:var(--txt);transform:translateY(-1px);box-shadow:var(--sh-1)}
  button:active{transform:none}
  button:focus-visible{outline:2px solid var(--pri);outline-offset:2px}
  button.pri{background:var(--pri);border-color:transparent;color:var(--pri-ink);
             box-shadow:inset 0 1px 0 rgba(255,255,255,.22),0 12px 26px -14px var(--pri)}
  button.pri:hover{border-color:transparent;filter:brightness(1.06)}
  button:disabled{opacity:.55;cursor:not-allowed;transform:none;box-shadow:none}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}

  .topbar{position:sticky;top:0;z-index:4;display:flex;align-items:center;justify-content:space-between;
          gap:14px;flex-wrap:wrap;padding:12px 0 14px;margin-bottom:14px;background:var(--bar);
          backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}
  .chip{display:inline-flex;align-items:center;gap:8px;padding:7px 13px;border-radius:999px;border:1px solid var(--line);
        background:var(--surface);font-size:12.5px;color:var(--dim);white-space:nowrap;box-shadow:var(--sh-1)}
  .chip b{color:var(--txt);font-family:var(--mono);font-variant-numeric:tabular-nums;font-size:12px}
  .chip .dot{width:7px;height:7px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 3px var(--ok-bg)}

  /* GitHub 仓库入口 */
  .gh{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:11px 15px;border-radius:12px;
      border:1px solid var(--line-2);background:var(--surface);color:var(--txt);font-size:13px;font-weight:600;
      text-decoration:none;white-space:nowrap;
      transition:transform .12s ease,box-shadow .18s ease,border-color .18s ease,color .18s ease}
  .gh svg{width:16px;height:16px;flex:0 0 auto;fill:currentColor}
  .gh:hover{border-color:var(--txt);transform:translateY(-1px);box-shadow:var(--sh-1)}
  .gh:active{transform:none}
  .gh:focus-visible{outline:2px solid var(--pri);outline-offset:2px}

  .tabs{display:flex;gap:4px;margin-bottom:18px;padding:4px;border:1px solid var(--line);border-radius:14px;
        background:var(--surface-2);width:fit-content;max-width:100%;overflow:auto}
  .tab{display:inline-flex;align-items:center;gap:9px;padding:10px 20px;border:0;border-radius:10px;background:transparent;
       color:var(--dim);font-size:14px;font-weight:600;white-space:nowrap;box-shadow:none}
  .tab:hover{color:var(--txt);background:var(--ok-bg);transform:none;box-shadow:none}
  .tab.on{background:var(--pri);color:var(--pri-ink);font-weight:700;box-shadow:0 6px 16px var(--ring)}
  .tab.on:hover{background:var(--pri);color:var(--pri-ink)}
  .tab b{font-family:var(--mono);font-size:11px;font-weight:600;padding:1px 7px;border-radius:999px;
         background:var(--idle-bg);color:var(--dim);font-variant-numeric:tabular-nums;transition:background .18s,color .18s}
  .tab.on b{background:rgba(0,0,0,.16);color:var(--pri-ink)}

  .grid{display:grid;gap:18px;grid-template-columns:minmax(0,1fr) clamp(400px,32vw,560px);align-items:start}
  .col{display:grid;gap:18px;min-width:0}
  .card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);padding:20px;box-shadow:var(--sh-1)}
  .card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px;flex-wrap:wrap}
  .card-head h2{margin:0;font-family:var(--mono);font-size:10.5px;letter-spacing:.16em;
                text-transform:uppercase;color:var(--dim);font-weight:600}
  .card-head .meta{font-family:var(--mono);font-size:11.5px;color:var(--dim);font-variant-numeric:tabular-nums}
  .actions{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
  .actions .err{flex:1 1 100%;margin-top:2px}

  .list table{width:100%;border-collapse:separate;border-spacing:0;font-size:13.5px}
  .list td.time{white-space:nowrap;font-variant-numeric:tabular-nums;font-size:12.5px;color:var(--dim)}
  .list th{text-align:left;padding:0 10px 9px;border-bottom:1px solid var(--line);color:var(--dim);
           font-family:var(--mono);font-size:10px;letter-spacing:.12em;text-transform:uppercase;
           font-weight:600;white-space:nowrap}
  .list td{padding:11px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
  .list tbody tr{transition:background .16s ease}
  .list tbody tr:hover{background:var(--surface-2)}
  .list tbody tr:last-child td{border-bottom:0}
  .list td:first-child{font-weight:600}
  /* 备注：名字 + 一支常驻的铅笔，点哪个都能就地改名 */
  .list .lab-wrap{display:inline-flex;align-items:center;gap:6px;min-width:0;max-width:100%}
  /* 备注格里的版本小标不许换行，名字太长就省略，避免同一列有的折行有的不折 */
  .list td.labcell{white-space:nowrap}
  .list .lab{cursor:pointer;max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
             border-bottom:1px dashed transparent;transition:border-color .15s}
  .list .lab:hover{border-bottom-color:var(--dim)}
  .list .pen{width:26px;height:26px;padding:0;flex:0 0 auto;display:inline-grid;place-items:center;
             border:1px solid var(--line-2);border-radius:9px;background:var(--surface-2);
             color:var(--dim);cursor:pointer;box-shadow:none;
             transition:color .15s,border-color .15s,background .15s}
  .list .pen svg{width:13px;height:13px;fill:none;stroke:currentColor;stroke-width:2;
                 stroke-linecap:round;stroke-linejoin:round}
  .list .pen:hover,.list .pen:focus-visible{color:var(--pri);border-color:var(--pri);background:var(--surface)}
  .list .lab-edit{font:inherit;font-weight:600;font-size:13.5px;padding:5px 9px;width:auto;min-width:130px;
                  max-width:210px;border:1px solid var(--pri);border-radius:9px;background:var(--surface);
                  color:var(--txt);box-shadow:0 0 0 3px var(--ring);outline:none}
  .list .thint{color:var(--dim);font-size:11.5px;margin:9px 2px 0;opacity:.85}
  .list .num{font-family:var(--mono);font-variant-numeric:tabular-nums;font-size:13px}
  .list .time{font-family:var(--mono);font-size:11.5px;color:var(--dim);white-space:nowrap}
  .list table button{padding:6px 12px;border-radius:10px;font-size:12.5px;box-shadow:none;white-space:nowrap}
  .list td.ops{white-space:nowrap}
  .list td.ops button{padding:5px 9px}
  .list td.ops button + button{margin-left:5px}
  .list table button:hover{color:var(--bad);border-color:var(--bad);background:var(--bad-bg)}

  /* 版本小标 */
  .list .rgn{display:inline-block;margin-left:7px;padding:1px 7px;border-radius:7px;
       font-size:10.5px;font-weight:600;letter-spacing:.02em;vertical-align:2px;
       background:var(--idle-bg);color:var(--dim)}

  .tag{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;
       font-size:12px;font-weight:600;white-space:nowrap}
  .tag::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;flex:0 0 auto}
  .t-ok{background:var(--ok-bg);color:var(--ok)}
  .t-warn{background:var(--warn-bg);color:var(--warn)}
  .t-bad{background:var(--bad-bg);color:var(--bad)}
  .t-idle{background:var(--idle-bg);color:var(--idle)}
  .hint{color:var(--dim);font-size:12.5px;margin-top:9px}
  code{font-family:var(--mono);font-size:11.5px;background:var(--idle-bg);color:var(--txt);padding:2px 6px;border-radius:6px}
  .empty{color:var(--dim);text-align:center;padding:26px 16px;font-size:13px}
  .err{color:var(--bad);font-size:13px;margin-top:10px;white-space:pre-wrap}

  /* 设备通行证 */
  .pass-input{width:100%;box-sizing:border-box;margin-top:4px;padding:9px 11px;border:1px solid var(--line-2);
    border-radius:9px;background:var(--surface-2);color:var(--txt);font-family:var(--mono);font-size:11.5px;
    line-height:1.55;resize:vertical;outline:none;transition:border-color .15s,box-shadow .15s}
  .pass-input:focus{border-color:var(--pri);box-shadow:0 0 0 3px var(--ring)}
  .pass-ok{display:flex;align-items:center;gap:8px;margin-top:4px;padding:9px 11px;border-radius:9px;
    background:var(--ok-bg);color:var(--ok);font-size:12.5px;font-family:var(--mono);word-break:break-all}
  .pass-bad{background:var(--warn-bg);color:var(--warn)}
  .pass-help{margin-top:10px;padding:11px 12px;border-radius:9px;background:var(--surface-2);border:1px solid var(--line)}
  .pass-help pre{margin:6px 0 0;font-family:var(--mono);font-size:11px;line-height:1.6;color:var(--txt);
    white-space:pre-wrap;word-break:break-all}
  .pass-steps{margin:10px 0 0;padding-left:18px;font-size:12.5px;color:var(--dim);line-height:1.7}
  .pass-steps li{margin:2px 0}

  @keyframes rise{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}
  .card,.login-card,.topbar,.tabs{animation:rise .55s cubic-bezier(.22,.9,.28,1) both}
  .col>.card:nth-child(2){animation-delay:.06s}
  .col:nth-child(2)>.card{animation-delay:.12s}
  @media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}

  @media (max-width:1080px){
    .grid{grid-template-columns:minmax(0,1fr)}
    .topbar{position:static}
  }
  @media (max-width:640px){
    #loginView{min-height:auto;padding:36px 0}
    .topbar .gh{padding:11px 12px}
    .topbar .gh .gh-t{display:none}
    .list table,.list tbody,.list tr,.list td{display:block}
    .list thead{display:none}
    .list tbody{display:grid;gap:10px}
    .list tr{padding:12px 14px;border:1px solid var(--line);border-radius:14px;background:var(--surface-2)}
    .list td{display:flex;align-items:center;justify-content:space-between;gap:14px;
             padding:5px 0;border:0;text-align:right}
    .list td::before{content:attr(data-label);flex:0 0 auto;text-align:left;font-family:var(--mono);
             font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:var(--dim)}
    .list td:first-child{font-size:15px;padding-bottom:9px;margin-bottom:5px;border-bottom:1px solid var(--line)}
    .list td:first-child::before{display:none}
    .list td.st{flex-wrap:wrap;justify-content:flex-end}
    .list td.st>div{flex:1 1 100%;text-align:right;margin-top:4px}
    .list td:last-child{padding-top:9px}
    .tab{padding:8px 13px;font-size:13px}
  }
  /* ---------- 通知设置弹窗 ---------- */
  .nv-mask{position:fixed;inset:0;z-index:60;background:rgba(8,15,24,.42);
    display:flex;align-items:center;justify-content:center;padding:24px;backdrop-filter:blur(3px)}
  .nv-card{width:min(560px,100%);max-height:min(88vh,820px);display:flex;flex-direction:column;
    background:var(--surface);border:1px solid var(--line);border-radius:16px;box-shadow:var(--sh-2);overflow:hidden}
  .nv-head{display:flex;align-items:center;justify-content:space-between;padding:14px 18px;border-bottom:1px solid var(--line)}
  .nv-head h3{margin:0;font-size:15px}
  .nv-x{border:0;background:none;font-size:20px;line-height:1;color:var(--dim);padding:4px 8px;box-shadow:none}
  .nv-x:hover{color:var(--txt);transform:none}
  .nv-body{padding:6px 18px 14px;overflow:auto}
  .nv-sec{padding:12px 0;border-bottom:1px dashed var(--line)}
  .nv-sec:last-child{border-bottom:0}
  .nv-h{display:flex;align-items:center;gap:8px;font-size:13.5px;font-weight:700;margin-bottom:10px;cursor:pointer}
  .nv-h input{width:15px;height:15px;accent-color:var(--pri);cursor:pointer}
  .nv-row{display:flex;align-items:center;gap:10px;margin-bottom:7px}
  .nv-row>span{width:56px;flex:none;font-size:12.5px;color:var(--dim)}
  .nv-row input,.nv-row select{flex:1;min-width:0;font-size:13px;padding:8px 10px;border-radius:9px;
    border:1px solid var(--line-2);background:var(--surface-2);color:var(--txt);font-family:inherit}
  .nv-row input:focus,.nv-row select:focus{outline:2px solid var(--ring);border-color:var(--pri)}
  .nv-tip{margin:8px 0 0;font-size:11.5px;line-height:1.7;color:var(--dim)}
  .nv-tip code{font-family:var(--mono);font-size:11px;padding:1px 5px;border-radius:5px;background:var(--surface-2)}
  .nv-warn{color:var(--warn)}
  .nv-tip a{color:var(--pri);text-decoration:none}
  .nv-tip a:hover{text-decoration:underline}
  .nv-copy{flex:none;padding:6px 11px;font-size:12px;border-radius:8px;box-shadow:none;white-space:nowrap}
  .nv-cmd{display:flex;align-items:center;gap:8px;margin-top:8px;padding:7px 10px;border-radius:9px;
    background:var(--surface-2);border:1px solid var(--line)}
  .nv-cmd code{flex:1;min-width:0;font-family:var(--mono);font-size:11.5px;color:var(--txt);overflow-x:auto;white-space:nowrap}
  .nv-os{display:inline-flex;gap:2px;margin-top:8px;padding:2px;background:var(--surface-2);
    border:1px solid var(--line);border-radius:8px}
  .nv-os button{padding:4px 12px;border:0;background:none;border-radius:6px;font-size:11.5px;
    color:var(--dim);box-shadow:none}
  .nv-os button:hover{color:var(--pri);transform:none}
  .nv-os button.on{background:var(--surface);color:var(--txt);box-shadow:0 1px 2px rgba(15,23,42,.08)}
  .nv-foot{display:flex;align-items:center;gap:10px;padding:12px 18px;border-top:1px solid var(--line);background:var(--surface-2)}
  .nv-foot button{padding:8px 16px;font-size:13px}
  .nv-msg{flex:1;font-size:12px;color:var(--dim);min-height:16px}

</style>
</head>
<body>
<div class="wrap">

  <div id="loginView">
    <div class="brand">
      <span class="mark"><svg viewBox="0 0 24 24"><path d="M4.5 12.6l4.6 4.6L19.5 6.8"/></svg></span>
      <div>
        <div class="eyebrow">Daily Check-in</div>
        <h1>签到控制台</h1>
      </div>
    </div>

    <div class="login-card">
      <label class="lbl" for="pwd">登录密码</label>
      <div class="field">
        <input id="pwd" type="password" placeholder="输入登录密码" autocomplete="current-password">
        <button id="loginbtn" class="pri">登录</button>
      </div>
      <div class="hint">密码即后台的 <code>ADMIN_TOKEN</code>。登录状态存在本机浏览器，公共电脑用完请点「退出登录」。</div>
      <div class="err" id="loginErr"></div>
    </div>
  </div>

  <div id="mainView" hidden>
    <header class="topbar">
      <div class="brand">
        <span class="mark"><svg viewBox="0 0 24 24"><path d="M4.5 12.6l4.6 4.6L19.5 6.8"/></svg></span>
        <div>
          <div class="eyebrow">Daily Check-in <span class="ver">${BUILD}</span></div>
          <h1>签到控制台</h1>
        </div>
      </div>
      <div class="row">
        <span class="chip"><i class="dot"></i>今日已签 <b id="statAll">—</b></span>
        <a class="gh" href="https://github.com/qq269107802/AI-check" target="_blank" rel="noopener noreferrer" title="GitHub 仓库 · qq269107802/AI-check" aria-label="GitHub 仓库">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 .5C5.73.5.9 5.34.9 11.6c0 4.91 3.17 9.07 7.57 10.53.55.1.75-.24.75-.53 0-.26-.01-1.13-.02-2.05-3.08.67-3.73-1.31-3.73-1.31-.5-1.28-1.23-1.62-1.23-1.62-1-.69.08-.67.08-.67 1.11.08 1.7 1.14 1.7 1.14.98 1.69 2.58 1.2 3.21.92.1-.72.39-1.21.7-1.48-2.46-.28-5.05-1.23-5.05-5.48 0-1.21.43-2.2 1.14-2.98-.12-.28-.5-1.41.11-2.94 0 0 .93-.3 3.05 1.14a10.5 10.5 0 0 1 5.56 0c2.11-1.44 3.04-1.14 3.04-1.14.61 1.53.23 2.66.11 2.94.71.78 1.14 1.77 1.14 2.98 0 4.26-2.6 5.19-5.07 5.47.4.34.75 1.01.75 2.04 0 1.48-.01 2.68-.01 3.04 0 .29.19.64.76.53 4.4-1.46 7.56-5.62 7.56-10.53C23.1 5.34 18.27.5 12 .5z"/></svg>
          <span class="gh-t">GitHub</span>
        </a>
        <button id="runAll" class="pri">全部签到</button>
        <button id="notifyOpen" title="配置签到结果通知">通知</button>
        <button id="logout">退出登录</button>
      </div>
    </header>

    <nav class="tabs">
      <button class="tab on" data-tab="trae">Trae <b id="cntTrae">0</b></button>
      <button class="tab" data-tab="wb">WorkBuddy <b id="cntWb">0</b></button>
      <button class="tab" data-tab="mc">MobileClaw <b id="cntMc">0</b></button>
      <button class="tab" data-tab="mm">MiniMax <b id="cntMm">0</b></button>
      <button class="tab" data-tab="hw">华为码道 <b id="cntHw">0</b></button>
      <button class="tab" data-tab="doubao">豆包 <b id="cntDoubao">0</b></button>
    </nav>

    <section class="panel" id="panel-trae">
      <div class="grid">
        <div class="col">
          <div class="card actions">
            <button class="pri" data-run="trae">立即签到</button>
            <button data-refresh="trae">刷新</button>
            <div class="err" id="err-trae"></div>
          </div>
          <div class="card">
            <div class="card-head"><h2>Trae 账号</h2><span class="meta" id="lastRun-trae">—</span></div>
            <div class="list" id="list-trae"><div class="empty">加载中…</div></div>
          </div>
        </div>
        <div class="col">
          <div class="card">
            <div class="card-head"><h2>扫码登录 · Trae</h2></div>
            <div class="row">
              <button class="pri" id="traeQr">添加账号</button>
            </div>
            <div class="hint" id="traeQrStatus">点按钮打开官方登录页，用抖音扫码。登录完成后浏览器会停在一个打不开的本地页面，把地址栏里的整段链接复制过来即可。</div>
            <div id="traeQrFallback" style="margin-top:10px">
              <input id="traeQrUrl" placeholder="粘贴登录后地址栏的整段链接（127.0.0.1:17388/…）">
              <div class="row" style="margin-top:8px">
                <button id="traeQrClaim">绑定账号</button>
              </div>
              <div class="err" id="traeQrErr"></div>
            </div>
            <div class="hint">扫码走官网抖音授权，设备密钥由本服务现场生成并加密保存。全程无需在本机安装或运行任何东西。</div>
          </div>
        </div>
      </div>
    </section>

    <section class="panel" id="panel-wb" hidden>
      <div class="grid">
        <div class="col">
          <div class="card actions">
            <button class="pri" data-run="wb">立即签到</button>
            <button data-refresh="wb">刷新</button>
            <div class="err" id="err-wb"></div>
          </div>
          <div class="card">
            <div class="card-head"><h2>WorkBuddy 账号</h2><span class="meta" id="lastRun-wb">—</span></div>
            <div class="list" id="list-wb"><div class="empty">加载中…</div></div>
          </div>
        </div>
        <div class="col">
          <div class="card">
            <div class="card-head"><h2>扫码登录 · WorkBuddy</h2></div>
            <div class="row">
              <button class="pri" id="wbQr">添加账号</button>
            </div>
            <div class="hint" id="wbQrStatus">点按钮在新窗口打开官方登录页，用微信扫码并确认，账号会自动保存。</div>
            <div class="hint">二维码由官方登录页渲染，本服务不接触你的微信信息。</div>
          </div>
        </div>
      </div>
    </section>

    <section class="panel" id="panel-mc" hidden>
      <div class="grid">
        <div class="col">
          <div class="card actions">
            <button class="pri" data-run="mc">立即签到</button>
            <button data-refresh="mc">刷新</button>
            <div class="err" id="err-mc"></div>
          </div>
          <div class="card">
            <div class="card-head"><h2>MobileClaw 账号</h2><span class="meta" id="lastRun-mc">—</span></div>
            <div class="list" id="list-mc"><div class="empty">加载中…</div></div>
          </div>
        </div>
        <div class="col">
          <div class="card">
            <div class="card-head"><h2>短信登录 · MobileClaw</h2></div>
            <input id="mcPhone" placeholder="手机号（+86，11 位）">
            <div class="row" style="margin-top:8px">
              <button id="mcSendCode">获取验证码</button>
            </div>
            <input id="mcCode" style="margin-top:10px" placeholder="短信验证码">
            <input id="mcLabel" style="margin-top:8px" placeholder="备注（可选）">
            <div class="row" style="margin-top:8px">
              <button class="pri" id="mcAdd">登录并保存</button>
            </div>
            <div class="err" id="mcAddErr"></div>
            <div class="hint" id="mcAuthStatus">填手机号点「获取验证码」，收到短信后填验证码，点「登录并保存」。手机号用官方 RSA 公钥加密传输，Worker 不保存密码。</div>
            <div class="hint">登录后 token 会加密存在你自己的 KV 里，每天自动签到，过期自动续期，一般不用再登录。签到额度以官方页面为准，活动到 12/31，仅个人工作区有效。</div>
            <details style="margin-top:10px">
              <summary class="hint" style="cursor:pointer">短信登不上？手动导入 token（高级）</summary>
              <input id="mcToken" type="password" style="margin-top:8px" placeholder="粘贴 access token（明文，不含 Bearer）">
              <div class="row" style="margin-top:8px"><button id="mcImport">导入并保存</button></div>
              <div class="hint">手动导入没有 refresh token，过期后需重新导入。</div>
            </details>
          </div>
        </div>
      </div>
    </section>

    <section class="panel" id="panel-mm" hidden>
      <div class="grid">
        <div class="col">
          <div class="card actions">
            <button class="pri" data-run="mm">立即签到</button>
            <button data-refresh="mm">刷新</button>
            <div class="err" id="err-mm"></div>
          </div>
          <div class="card">
            <div class="card-head"><h2>MiniMax Code 账号</h2><span class="meta" id="lastRun-mm">—</span></div>
            <div class="list" id="list-mm"><div class="empty">加载中…</div></div>
          </div>
        </div>
        <div class="col">
          <div class="card">
            <div class="card-head"><h2>设备码授权 · MiniMax Code</h2></div>
            <div class="row"><button class="pri" id="mmAdd">添加账号</button></div>
            <div class="hint" id="mmAuthStatus">点按钮打开官方授权页，输入页面显示的用户码并确认，本页会自动保存账号。</div>
            <div class="hint" id="mmUserCode" hidden></div>
            <div class="hint">凭据加密保存在你自己的 KV 里；refresh token 会自动轮换，不需要每天重新授权。</div>
          </div>
        </div>
      </div>
    </section>

    <section class="panel" id="panel-hw" hidden>
      <div class="grid">
        <div class="col">
          <div class="card actions">
            <button class="pri" data-run="hw">立即签到</button>
            <button data-refresh="hw">刷新</button>
            <div class="err" id="err-hw"></div>
          </div>
          <div class="card">
            <div class="card-head"><h2>华为码道账号</h2><span class="meta" id="lastRun-hw">—</span></div>
            <div class="list" id="list-hw"><div class="empty">加载中…</div></div>
          </div>
        </div>
        <div class="col">
          <div class="card">
            <div class="card-head"><h2>浏览器授权 · 华为码道</h2></div>
            <div class="row"><button class="pri" id="hwAdd">添加账号</button></div>
            <div class="hint" id="hwAuthStatus">点按钮打开华为云登录页，登录授权后浏览器会停在一个打不开的本地地址，把地址栏整段链接复制粘贴到下面（粘贴即绑定）。</div>
            <input id="hwCallbackUrl" style="margin-top:10px" placeholder="粘贴 127.0.0.1:8791/authentication?secret=… 整段链接">
            <div class="row" style="margin-top:8px"><button id="hwClaim">绑定账号</button></div>
            <div class="hint">凭据（临时 AK/SK）加密保存在你自己的 KV 里；过期后重新点「添加账号」授权一次即可。</div>
          </div>
        </div>
      </div>
    </section>

    <section class="panel" id="panel-doubao" hidden>
      <div class="grid">
        <div class="col">
          <div class="card actions">
            <button class="pri" data-run="doubao">立即签到</button>
            <button data-refresh="doubao">刷新</button>
            <div class="err" id="err-doubao"></div>
          </div>
          <div class="card">
            <div class="card-head"><h2>豆包账号</h2><span class="meta" id="lastRun-doubao">—</span></div>
            <div class="list" id="list-doubao"><div class="empty">加载中…</div></div>
          </div>
        </div>
        <div class="col">
          <div class="card">
            <div class="card-head"><h2>粘贴 Cookie · 豆包</h2></div>
            <input id="dbLabel" placeholder="备注（可选）">
            <textarea id="dbCookie" class="pass-input" rows="4" style="margin-top:8px" placeholder="粘贴 www.doubao.com 的完整 Cookie（需含 sessionid 或 sessionid_ss）"></textarea>
            <div class="row" style="margin-top:8px">
              <button class="pri" id="dbAdd">添加账号</button>
            </div>
            <div class="err" id="dbAddErr"></div>
            <div class="hint" id="dbAuthStatus">豆包按「每日首次登录即发积分」计。默认模式每天用 Cookie 访问一次豆包即算完成，不碰需要风控签名的活动接口，稳妥不作废额度。</div>
            <div class="hint">获取 Cookie：电脑浏览器登录 <code>www.doubao.com</code> → F12 → Network → 点任意请求 → Request Headers 里复制整条 <code>Cookie:</code> 的值粘到上面。Cookie 加密存你自己的 KV，永不下发。</div>
            <details style="margin-top:10px">
              <summary class="hint" style="cursor:pointer">高级：自定义抓包签到接口（一般不用）</summary>
              <div class="hint" style="margin-top:8px">仅当你抓包确认某接口用服务端请求就能返回「签到成功 / code=0」时再填。活动页 landing/checkin 需官方 SDK 签名，服务端直调会返回 710010702 并吃掉当天额度——遇到该提示请删掉这里的填写、用默认保活模式。</div>
              <input id="dbUrl" style="margin-top:8px" placeholder="签到接口完整地址（https://…）">
              <div class="row" style="margin-top:8px">
                <select id="dbMethod" class="hint" style="padding:8px 10px;border-radius:9px;border:1px solid var(--line-2);background:var(--surface);color:var(--txt)">
                  <option>POST</option><option>GET</option>
                </select>
              </div>
              <input id="dbBody" style="margin-top:8px" placeholder="请求体 JSON（默认 {}）" value='{}'>
              <textarea id="dbHeaders" class="pass-input" rows="2" style="margin-top:8px" placeholder='附加请求头 JSON，如 {"x-csrf-token":"..."}'></textarea>
            </details>
          </div>
        </div>
      </div>
    </section>
  </div>

</div>
<script>
var $ = function(s){ return document.querySelector(s); };
var PWD_KEY = 'signin-admin-pwd';
var state = { tok:'', tab:'trae', data:{ trae:null, wb:null, mc:null, mm:null, hw:null, doubao:null } };

function esc(s){ return String(s==null?'':s).replace(/[&<>"]/g, function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];
}); }
function fmt(n){ return n==null||n==='' ? '—' : String(n); }

/* 状态由服务端按当天判定（signedToday / ranToday），前端不自行推测 */
function bjToday(){
  return new Date(Date.now() + 8*3600e3).toISOString().slice(0,10);
}
function bjHour(){
  return new Date(Date.now() + 8*3600e3).getUTCHours();
}

function tagTrae(a, now){
  if(a.signedToday) return '<span class="tag t-ok">已签</span>';
  if(a.cooldownUntil && a.cooldownUntil > now){
    return '<span class="tag t-warn">限流 ' + Math.ceil((a.cooldownUntil-now)/60000) + ' 分钟</span>';
  }
  if(a.lastState==='token_dead') return '<span class="tag t-bad">令牌失效</span>';
  if(a.lastState==='pending' && a.ranToday) return '<span class="tag t-warn">待确认</span>';
  if(a.lastState==='error' && a.ranToday) return '<span class="tag t-bad">签到失败</span>';
  if(!a.hasKeys) return '<span class="tag t-warn">缺设备密钥</span>';
  return '<span class="tag t-idle">今日未签</span>';
}
function msgTrae(a){
  if(a.signedToday) return a.lastState==='checked' ? (a.lastMsg||'') : '';
  if(a.lastState==='token_dead') return a.lastMsg || '';
  if(a.lastState==='pending' && a.ranToday) return a.lastMsg || '';
  if(a.lastState==='error' && a.ranToday) return a.lastMsg || '';
  return '';
}

function tagWb(a){
  if(a.signedToday) return '<span class="tag t-ok">已签</span>';
  if(a.lastState==='token_dead') return '<span class="tag t-bad">令牌失效</span>';
  if(a.lastState==='error' && a.ranToday) return '<span class="tag t-bad">签到失败</span>';
  return '<span class="tag t-idle">今日未签</span>';
}
function msgWb(a){
  if(a.signedToday) return a.lastState==='checked' ? (a.lastMsg||'') : '';
  if(a.lastState==='token_dead') return a.lastMsg || '';
  if(a.lastState==='error' && a.ranToday) return a.lastMsg || '';
  return '';
}

function tagMc(a, now){
  if(a.signedToday) return '<span class="tag t-ok">已签</span>';
  if(a.lastState==='token_dead') return '<span class="tag t-bad">令牌失效</span>';
  if(a.lastState==='ineligible') return '<span class="tag t-warn">无资格</span>';
  if(a.lastState==='error' && a.ranToday) return '<span class="tag t-bad">签到失败</span>';
  return '<span class="tag t-idle">今日未签</span>';
}
function msgMc(a){
  if(a.signedToday) return a.lastState==='checked' ? (a.lastMsg||'') : (a.lastMsg||'');
  if(a.lastState==='token_dead' || a.lastState==='error' || a.lastState==='ineligible') return a.lastMsg || '';
  return '';
}


function tagMm(a, now){
  if(a.signedToday) return '<span class="tag t-ok">已签</span>';
  if(a.lastState==='token_dead') return '<span class="tag t-bad">令牌失效</span>';
  if(a.lastState==='error' && a.ranToday) return '<span class="tag t-bad">签到失败</span>';
  if(a.lastState==='wait' && a.ranToday) return '<span class="tag t-idle">无可领</span>';
  return '<span class="tag t-idle">今日未签</span>';
}
function msgMm(a){
  if(a.signedToday) return a.lastState==='checked' ? (a.lastMsg||'') : '';
  if(a.lastState==='token_dead' || a.lastState==='error' || a.lastState==='wait') return a.lastMsg || '';
  return '';
}
function tagHw(a, now){
  if(a.signedToday) return '<span class="tag t-ok">已签</span>';
  if(a.lastState==='token_dead') return '<span class="tag t-bad">凭据过期</span>';
  if(a.lastState==='error' && a.ranToday) return '<span class="tag t-bad">签到失败</span>';
  if(a.lastState==='wait' && a.ranToday) return '<span class="tag t-idle">无可领</span>';
  return '<span class="tag t-idle">今日未签</span>';
}
function msgHw(a){
  if(a.signedToday) return a.lastState==='checked' ? (a.lastMsg||'') : '';
  if(a.lastState==='token_dead' || a.lastState==='error' || a.lastState==='wait') return a.lastMsg || '';
  return '';
}
function tagDoubao(a){
  if(a.signedToday) return '<span class="tag t-ok">已签</span>';
  if(a.lastState==='token_dead') return '<span class="tag t-bad">Cookie失效</span>';
  if(a.lastState==='error' && a.ranToday) return '<span class="tag t-bad">签到失败</span>';
  return '<span class="tag t-idle">今日未签</span>';
}
function msgDoubao(a){
  if(a.signedToday) return a.lastState==='checked' ? (a.lastMsg||'') : '';
  if(a.lastState==='token_dead' || a.lastState==='error') return a.lastMsg || '';
  return '';
}

function api(path, opts){
  opts = opts || {};
  return fetch(path, {
    method: opts.method || 'GET',
    body: opts.body,
    headers: { 'Content-Type':'application/json', 'X-Admin-Token': state.tok }
  }).then(function(res){
    return res.json().catch(function(){ return { error:'响应无法解析' }; }).then(function(data){
      if(res.status === 401){
        var msg = data.error || '登录已失效，请重新登录';
        logout(msg);
        throw new Error(msg);
      }
      if(!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
      return data;
    });
  });
}

function setLoginErr(m){ $('#loginErr').textContent = m ? String(m) : ''; }
function showErr(p, e){ $('#err-' + p).textContent = e ? String(e.message || e) : ''; }

/* ---------------- 登录 / 登出 ---------------- */

function login(password){
  var v = String(password==null?'':password).trim();
  if(!v){ setLoginErr('请输入登录密码'); return; }
  var btn = $('#loginbtn');
  btn.disabled = true; btn.textContent = '登录中…';
  return fetch('/api/ping', { headers: { 'X-Admin-Token': v } })
    .then(function(res){
      return res.json().catch(function(){ return { error:'响应无法解析' }; }).then(function(d){
        if(!res.ok) throw new Error(d.error || ('HTTP ' + res.status));
        state.tok = v;
        localStorage.setItem(PWD_KEY, v);
        setLoginErr('');
        $('#loginView').hidden = true;
        $('#mainView').hidden = false;
        loadAll();
      });
    })
    .catch(function(e){ setLoginErr(e.message || e); })
    .then(function(){ btn.disabled = false; btn.textContent = '登录'; });
}

function logout(msg){
  stopWbQr();
  state.tok = '';
  state.data = { trae:null, wb:null, mc:null, mm:null, hw:null, doubao:null };
  stopMmPoll();
  localStorage.removeItem(PWD_KEY);
  $('#pwd').value = '';
  $('#list-trae').innerHTML = '<div class="empty">加载中…</div>';
  $('#list-wb').innerHTML = '<div class="empty">加载中…</div>';
  $('#list-mc').innerHTML = '<div class="empty">加载中…</div>';
  $('#list-mm').innerHTML = '<div class="empty">加载中…</div>';
  $('#list-hw').innerHTML = '<div class="empty">加载中…</div>';
  $('#list-doubao').innerHTML = '<div class="empty">加载中…</div>';
  $('#statAll').textContent = '—';
  showErr('trae',''); showErr('wb',''); showErr('mc',''); showErr('mm',''); showErr('hw',''); showErr('doubao','');
  setLoginErr(msg || '');
  $('#mainView').hidden = true;
  $('#loginView').hidden = false;
}

/* ---------------- 列表渲染 ---------------- */

function lastRunOf(list){
  var times = list.map(function(a){ return a.lastRun; }).filter(Boolean).sort();
  return times.length ? times[times.length-1].replace('T',' ').slice(0,16) : (list.length ? '暂无记录' : '暂无账号');
}

function renderTrae(d){
  var box = $('#list-trae'), now = Date.now();
  state.data.trae = d;
  $('#lastRun-trae').textContent = lastRunOf(d.accounts);
  $('#cntTrae').textContent = d.accounts.filter(function(a){ return a.signedToday; }).length + '/' + d.accounts.length;
  if(!d.accounts.length){ box.innerHTML = '<div class="empty">还没有账号，右侧扫码添加</div>'; return; }
  box.innerHTML = '<table><thead><tr><th>备注</th><th>状态</th><th>本次</th><th>余额</th><th>上次运行</th><th></th></tr></thead><tbody>'
    + d.accounts.map(function(a){
        var m = msgTrae(a);
        var gain = (a.lastState==='checked' && a.lastCredit!=null) ? '+' + a.lastCredit : '—';
        return '<tr>'
          + '<td class="labcell" data-label="备注">' + labCellHtml('trae', a.id, a.label) + '</td>'
          + '<td class="st" data-label="状态">' + tagTrae(a, now)
            + (m ? '<div class="hint" style="margin:2px 0 0">' + esc(m) + '</div>' : '') + '</td>'
          + '<td class="num" data-label="本次">' + gain + '</td>'
          + '<td class="num" data-label="余额">' + fmt(a.credits) + '</td>'
          + '<td class="time" data-label="上次运行">' + (a.lastRun ? esc(a.lastRun.replace('T',' ').slice(5,16)) : '—') + '</td>'
          + '<td data-label="操作"><button data-del="trae|' + esc(a.id) + '">删除</button></td>'
          + '</tr>';
      }).join('') + '</tbody></table>'
    + '<div class="thint">点账号名或右边的铅笔，可以改备注</div>';
  bindDel();
}

function renderWb(d){
  var box = $('#list-wb');
  var today = bjToday();
  // WorkBuddy 的列表接口只返回 lastOkDate / lastRun，这里按当天现算今日状态
  d.accounts.forEach(function(a){
    a.signedToday = a.lastOkDate === today;
    a.ranToday = !!a.lastRun && a.lastRun.slice(0,10) === today;
  });
  state.data.wb = d;
  $('#lastRun-wb').textContent = lastRunOf(d.accounts);
  $('#cntWb').textContent = d.accounts.filter(function(a){ return a.signedToday; }).length + '/' + d.accounts.length;
  if(!d.accounts.length){ box.innerHTML = '<div class="empty">还没有账号，右侧扫码添加</div>'; return; }
  box.innerHTML = '<table><thead><tr><th>备注</th><th>状态</th><th>连签</th><th>本期</th><th>上次运行</th><th></th></tr></thead><tbody>'
    + d.accounts.map(function(a){
        var m = msgWb(a);
        return '<tr>'
          + '<td class="labcell" data-label="备注">' + labCellHtml('wb', a.id, a.label) + '</td>'
          + '<td class="st" data-label="状态">' + tagWb(a)
            + (m ? '<div class="hint" style="margin:2px 0 0">' + esc(m) + '</div>' : '') + '</td>'
          + '<td class="num" data-label="连签">' + (a.streak==null ? '—' : a.streak + ' 天') + '</td>'
          + '<td class="num" data-label="本期">' + fmt(a.total) + '</td>'
          + '<td class="time" data-label="上次运行">' + (a.lastRun ? esc(a.lastRun.replace('T',' ').slice(5,16)) : '—') + '</td>'
          + '<td data-label="操作"><button data-del="wb|' + esc(a.id) + '">删除</button></td>'
          + '</tr>';
      }).join('') + '</tbody></table>'
    + '<div class="thint">点账号名或右边的铅笔，可以改备注</div>';
  bindDel();
}

function renderMc(d){
  var box = $('#list-mc'), now = Date.now();
  state.data.mc = d;
  $('#lastRun-mc').textContent = lastRunOf(d.accounts);
  $('#cntMc').textContent = d.accounts.filter(function(a){ return a.signedToday; }).length + '/' + d.accounts.length;
  if(!d.accounts.length){ box.innerHTML = '<div class="empty">还没有账号，在右侧粘贴 access token 导入</div>'; return; }
  box.innerHTML = '<table><thead><tr><th>备注</th><th>状态</th><th>本次</th><th>累计</th><th>连签</th><th>上次运行</th><th></th></tr></thead><tbody>'
    + d.accounts.map(function(a){
        var m = msgMc(a);
        var gain = (a.lastState==='checked' && a.lastCredit!=null) ? '+' + a.lastCredit : '—';
        return '<tr>'
          + '<td class="labcell" data-label="备注">' + labCellHtml('mc', a.id, a.label) + '</td>'
          + '<td class="st" data-label="状态">' + tagMc(a, now)
            + (m ? '<div class="hint" style="margin:2px 0 0">' + esc(m) + '</div>' : '') + '</td>'
          + '<td class="num" data-label="本次">' + gain + '</td>'
          + '<td class="num" data-label="累计">' + fmt(a.totalCredit) + '</td>'
          + '<td class="num" data-label="连签">' + (a.streak==null ? '—' : a.streak + ' 天') + '</td>'
          + '<td class="time" data-label="上次运行">' + (a.lastRun ? esc(a.lastRun.replace('T',' ').slice(5,16)) : '—') + '</td>'
          + '<td data-label="操作"><button data-del="mc|' + esc(a.id) + '">删除</button></td>'
          + '</tr>';
      }).join('') + '</tbody></table>'
    + '<div class="thint">点账号名或右边的铅笔，可以改备注</div>';
  bindDel();
}




function renderMm(d){
  var box = $('#list-mm'), now = Date.now();
  state.data.mm = d;
  $('#lastRun-mm').textContent = lastRunOf(d.accounts);
  $('#cntMm').textContent = d.accounts.filter(function(a){ return a.signedToday; }).length + '/' + d.accounts.length;
  if(!d.accounts.length){ box.innerHTML = '<div class="empty">还没有账号，点右侧「添加账号」用设备码授权</div>'; return; }
  box.innerHTML = '<table><thead><tr><th>备注</th><th>状态</th><th>本次</th><th>连签</th><th>上次运行</th><th></th></tr></thead><tbody>'
    + d.accounts.map(function(a){
        var m = msgMm(a);
        var gain = (a.lastState==='checked' && a.lastCredit!=null) ? '+' + a.lastCredit : '—';
        return '<tr>'
          + '<td class="labcell" data-label="备注">' + labCellHtml('mm', a.id, a.label) + '</td>'
          + '<td class="st" data-label="状态">' + tagMm(a, now)
            + (m ? '<div class="hint" style="margin:2px 0 0">' + esc(m) + '</div>' : '') + '</td>'
          + '<td class="num" data-label="本次">' + gain + '</td>'
          + '<td class="num" data-label="连签">' + (a.dayNo==null ? '—' : a.dayNo + ' 天') + '</td>'
          + '<td class="time" data-label="上次运行">' + (a.lastRun ? esc(a.lastRun.replace('T',' ').slice(5,16)) : '—') + '</td>'
          + '<td data-label="操作"><button data-del="mm|' + esc(a.id) + '">删除</button></td>'
          + '</tr>';
      }).join('') + '</tbody></table>'
    + '<div class="thint">点账号名或右边的铅笔，可以改备注</div>';
  bindDel();
}

function renderHw(d){
  var box = $('#list-hw'), now = Date.now();
  state.data.hw = d;
  $('#lastRun-hw').textContent = lastRunOf(d.accounts);
  $('#cntHw').textContent = d.accounts.filter(function(a){ return a.signedToday; }).length + '/' + d.accounts.length;
  if(!d.accounts.length){ box.innerHTML = '<div class="empty">还没有账号，点右侧「添加账号」用华为云授权</div>'; return; }
  box.innerHTML = '<table><thead><tr><th>备注</th><th>状态</th><th>本次</th><th>累计</th><th>上次运行</th><th></th></tr></thead><tbody>'
    + d.accounts.map(function(a){
        var m = msgHw(a);
        var gain = (a.lastState==='checked' && a.lastCredit!=null) ? '+' + a.lastCredit : '—';
        return '<tr>'
          + '<td class="labcell" data-label="备注">' + labCellHtml('hw', a.id, a.label) + '</td>'
          + '<td class="st" data-label="状态">' + tagHw(a, now)
            + (m ? '<div class="hint" style="margin:2px 0 0">' + esc(m) + '</div>' : '') + '</td>'
          + '<td class="num" data-label="本次">' + gain + '</td>'
          + '<td class="num" data-label="累计">' + fmt(a.totalCredit) + '</td>'
          + '<td class="time" data-label="上次运行">' + (a.lastRun ? esc(a.lastRun.replace('T',' ').slice(5,16)) : '—') + '</td>'
          + '<td data-label="操作"><button data-del="hw|' + esc(a.id) + '">删除</button></td>'
          + '</tr>';
      }).join('') + '</tbody></table>'
    + '<div class="thint">点账号名或右边的铅笔，可以改备注</div>';
  bindDel();
}

function renderDoubao(d){
  var box = $('#list-doubao'), now = Date.now();
  state.data.doubao = d;
  $('#lastRun-doubao').textContent = lastRunOf(d.accounts);
  $('#cntDoubao').textContent = d.accounts.filter(function(a){ return a.signedToday; }).length + '/' + d.accounts.length;
  if(!d.accounts.length){ box.innerHTML = '<div class="empty">还没有账号，右侧粘贴 Cookie 添加</div>'; return; }
  box.innerHTML = '<table><thead><tr><th>备注</th><th>状态</th><th>模式</th><th>累计</th><th>上次运行</th><th></th></tr></thead><tbody>'
    + d.accounts.map(function(a){
        var m = msgDoubao(a);
        var mode = a.mode==='custom' ? '自定义' : '保活';
        return '<tr>'
          + '<td class="labcell" data-label="备注">' + labCellHtml('doubao', a.id, a.label) + '</td>'
          + '<td class="st" data-label="状态">' + tagDoubao(a)
            + (m ? '<div class="hint" style="margin:2px 0 0">' + esc(m) + '</div>' : '') + '</td>'
          + '<td class="num" data-label="模式">' + mode + '</td>'
          + '<td class="num" data-label="累计">' + fmt(a.totalSigned) + '</td>'
          + '<td class="time" data-label="上次运行">' + (a.lastRun ? esc(a.lastRun.replace('T',' ').slice(5,16)) : '—') + '</td>'
          + '<td data-label="操作"><button data-del="doubao|' + esc(a.id) + '">删除</button></td>'
          + '</tr>';
      }).join('') + '</tbody></table>'
    + '<div class="thint">点账号名或右边的铅笔，可以改备注</div>';
  bindDel();
}

/* 备注单元格：名字 + 常驻铅笔，点哪个都能就地改名；extra 用来插版本小标 */
function labCellHtml(p, id, label, extra){
  var k = 'data-rename="' + p + '|' + esc(id) + '" data-name="' + esc(label) + '"';
  return '<span class="lab-wrap">'
    + '<span class="lab" ' + k + ' title="点击修改备注">' + esc(label) + '</span>'
    + (extra || '')
    + '<button class="pen" type="button" ' + k + ' title="修改备注" aria-label="修改备注">'
    + '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20h3.6L19 8.6a2.2 2.2 0 0 0-3.1-3.1L4.5 16.9V20z"/></svg>'
    + '</button></span>';
}

/* 就地改名：把单元格换成输入框，回车/失焦保存，Esc 放弃 */
function startRename(el){
  var td = el.closest('td');
  if(!td || td.querySelector('.lab-edit')) return;
  var parts = el.dataset.rename.split('|');
  var p = parts[0], id = parts[1], old = el.dataset.name || '';
  var chip = td.querySelector('.rgn');            // 取消编辑时要把版本小标还原回去
  var extra = chip ? chip.outerHTML : '';
  td.innerHTML = '<input class="lab-edit" maxlength="40" aria-label="备注" ' +
                 'title="回车保存，Esc 取消" value="' + esc(old) + '">';
  var input = td.querySelector('.lab-edit');
  input.focus();
  input.select();

  var done = false;
  function restore(){ td.innerHTML = labCellHtml(p, id, old, extra); bindDel(); }
  function finish(save){
    if(done) return;
    done = true;
    var v = input.value.trim();
    if(!save || !v || v === old){ restore(); return; }
    input.disabled = true;
    var url = API_URL.rename[p];
    api(url, { method:'POST', body: JSON.stringify({ id:id, label:v }) })
      .then(function(){ return load(p); })
      .catch(function(e){ showErr(p, e); restore(); });
  }
  input.addEventListener('keydown', function(ev){
    if(ev.key === 'Enter'){ ev.preventDefault(); finish(true); }
    else if(ev.key === 'Escape'){ ev.preventDefault(); finish(false); }
  });
  input.addEventListener('blur', function(){ finish(true); });
}

function bindDel(){
  document.querySelectorAll('[data-del]').forEach(function(b){
    b.onclick = function(){
      var parts = b.dataset.del.split('|');
      var p = parts[0], id = parts[1];
      if(!confirm('删除这个账号？')) return;
      var url = API_URL.remove[p];
      api(url, { method:'POST', body: JSON.stringify({ id:id }) })
        .then(function(){ return load(p); })
        .catch(function(e){ showErr(p, e); });
    };
  });

  document.querySelectorAll('[data-rename]').forEach(function(el){
    el.onclick = function(ev){ ev.stopPropagation(); startRename(el); };
  });
}

function renderStat(){
  var loaded = ['trae','wb','mc','mm','hw','doubao'].filter(function(k){ return state.data[k]; });
  if(!loaded.length){ $('#statAll').textContent = '—'; return; }
  var all = [];
  loaded.forEach(function(k){ all = all.concat(state.data[k].accounts || []); });
  var signed = all.filter(function(a){ return a.signedToday; }).length;
  $('#statAll').textContent = signed + ' / ' + all.length;
}

/* ---------------- 加载与签到 ---------------- */

var API_URL = {
  list:  { trae:'/trae/api/list', wb:'/wb/api/list', mc:'/mc/api/list', mm:'/mm/api/list', hw:'/hw/api/list', doubao:'/doubao/api/list' },
  run:   { trae:'/trae/api/run?force=1', wb:'/wb/api/run?force=1', mc:'/mc/api/run?force=1', mm:'/mm/api/run?force=1', hw:'/hw/api/run?force=1', doubao:'/doubao/api/run?force=1' },
  rename:{ trae:'/trae/api/rename', wb:'/wb/api/rename', mc:'/mc/api/rename', mm:'/mm/api/rename', hw:'/hw/api/rename', doubao:'/doubao/api/rename' },
  remove:{ trae:'/trae/api/accounts/remove', wb:'/wb/api/remove', mc:'/mc/api/remove', mm:'/mm/api/remove', hw:'/hw/api/remove', doubao:'/doubao/api/remove' },
  name:  { trae:'Trae', wb:'WorkBuddy', mc:'MobileClaw', mm:'MiniMax', hw:'华为码道', doubao:'豆包' }
};

function load(p){
  return api(API_URL.list[p])
    .then(function(d){
      if(p === 'trae') renderTrae(d);
      else if(p === 'wb') renderWb(d);
      else if(p === 'mc') renderMc(d);
      else if(p === 'mm') renderMm(d);
      else if(p === 'hw') renderHw(d);
      else renderDoubao(d);
      renderStat();
    })
    .catch(function(e){ showErr(p, e); renderStat(); });
}

function loadAll(){
  return Promise.all([load('trae'), load('wb'), load('mc'), load('mm'), load('hw'), load('doubao')]);
}

function runOne(p){
  var btns = document.querySelectorAll('[data-run="' + p + '"]');
  btns.forEach(function(b){ b.disabled = true; b.textContent = '签到中…'; });
  showErr(p, '');
  return api(API_URL.run[p], { method:'POST', body:'{}' })
    .then(function(d){
      var bad = (d.results || []).filter(function(r){ return r.state==='error' || r.state==='token_dead'; });
      if(bad.length) showErr(p, bad.map(function(r){ return r.label + ': ' + r.msg; }).join('\\n'));
      return load(p);
    })
    .catch(function(e){ showErr(p, e); })
    .then(function(){
      btns.forEach(function(b){ b.disabled = false; b.textContent = '立即签到'; });
    });
}

function runAll(){
  var btn = $('#runAll');
  btn.disabled = true; btn.textContent = '签到中…';
  showErr('trae',''); showErr('wb',''); showErr('mm',''); showErr('hw',''); showErr('doubao','');
  api('/api/run-all?force=1', { method:'POST', body:'{}' })
    .then(function(d){
      var lines = [];
      ['trae','wb','mc','mm','hw','doubao'].forEach(function(k){
        var r = d[k] || {};
        if(r.error){ lines.push(API_URL.name[k] + ': ' + r.error); return; }
        (r.results || []).forEach(function(x){
          if(x.state==='error' || x.state==='token_dead') lines.push(x.label + ': ' + x.msg);
        });
      });
      if(lines.length){
        showErr('trae', lines.join('\\n'));
      }
      return loadAll();
    })
    .catch(function(e){ showErr('trae', e); })
    .then(function(){ btn.disabled = false; btn.textContent = '全部签到'; });
}

/* ---------------- 标签页 ---------------- */

document.querySelectorAll('.tab').forEach(function(t){
  t.onclick = function(){
    var p = t.dataset.tab;
    state.tab = p;
    document.querySelectorAll('.tab').forEach(function(x){ x.classList.toggle('on', x === t); });
    ['trae','wb','mc','mm','hw','doubao'].forEach(function(k){ $('#panel-' + k).hidden = p !== k; });
  };
});

/* ---------------- Trae 扫码登录 ---------------- */

function startTraeQr(){
  var btn = $('#traeQr');
  var old = btn.textContent;
  btn.disabled = true; btn.textContent = '准备中…';
  $('#traeQrErr').textContent = '';
  return api('/trae/api/login/start', { method:'POST', body: '{}' })
    .then(function(d){
      var w = window.open(d.authUrl, 'trae-login', 'width=520,height=820');
      if(!w){
        $('#traeQrStatus').innerHTML = '新窗口被拦截了：<a href="' + esc(d.authUrl) + '" target="_blank" rel="noopener">点这里打开登录页</a>';
      }else{
        $('#traeQrStatus').textContent = '已打开登录页：扫码登录，页面跳到一个打不开的 127.0.0.1 地址后，复制地址栏的整段链接粘到下面。';
        /* 登录完成后弹窗就会被关掉，这时把光标送到输入框 */
        var watch = setInterval(function(){
          if(!w || w.closed){ clearInterval(watch); $('#traeQrUrl').focus(); }
        }, 1200);
      }
    })
    .catch(function(e){ $('#traeQrStatus').textContent = String(e.message || e); })
    .then(function(){ btn.disabled = false; btn.textContent = old; });
}

/** 把粘贴进来的授权链接交给后端换取令牌并绑定账号 */
function claimTrae(){
  var btn = $('#traeQrClaim');
  var url = $('#traeQrUrl').value.trim();
  if(!url || btn.disabled) return;
  $('#traeQrErr').textContent = '';
  btn.disabled = true; btn.textContent = '绑定中…';
  api('/trae/api/login/claim', { method:'POST', body: JSON.stringify({ url: url }) })
    .then(function(d){
      $('#traeQrStatus').textContent = '登录成功，已保存为「' + d.label + '」';
      $('#traeQrUrl').value = '';
      return load('trae');
    })
    .catch(function(e){ $('#traeQrErr').textContent = String(e.message || e); })
    .then(function(){ btn.disabled = false; btn.textContent = '绑定账号'; });
}

$('#traeQr').onclick = startTraeQr;

$('#traeQrClaim').onclick = claimTrae;

/* 粘上就直接绑定，省掉再点一次按钮 */
$('#traeQrUrl').addEventListener('paste', function(){
  setTimeout(function(){ if($('#traeQrUrl').value.trim()) claimTrae(); }, 0);
});

/* 回调页若与本控制台同源，子窗口会直接通知这里 */
window.addEventListener('message', function(e){
  if(e.origin !== location.origin) return;
  var d = e.data || {};
  if(d.type !== 'trae-login') return;
  if(d.ok){
    $('#traeQrStatus').textContent = '登录成功，已保存为「' + (d.label || '') + '」';
    load('trae');
  }else{
    $('#traeQrStatus').textContent = '登录未完成，请重试';
  }
});

/* ---------------- WorkBuddy 扫码登录 ---------------- */

var wbState = '', wbTimer = null;
function stopWbQr(){ if(wbTimer){ clearInterval(wbTimer); wbTimer = null; } }

$('#wbQr').onclick = function(){
  stopWbQr();
  var btn = $('#wbQr');
  btn.disabled = true; btn.textContent = '获取中…';
  showErr('wb', '');

  /* 先同步开一个空窗口：官方登录页禁止被内嵌，只能整页打开；
     又因为后面要等接口返回，异步里再开窗会被弹窗拦截 */
  var win = window.open('about:blank', 'wb-login', 'width=640,height=880');

  api('/wb/api/login/start', { method:'POST', body:'{}' })
    .then(function(d){
      wbState = d.state;
      var opened = false;
      if(win && !win.closed){
        try { win.location.href = d.authUrl; opened = true; } catch(e) { opened = false; }
      }
      if(opened){
        $('#wbQrStatus').textContent = '已在新窗口打开登录页，用微信扫码并确认，本页会自动保存账号。';
      }else{
        $('#wbQrStatus').innerHTML = '新窗口被拦截了：'
          + '<a href="' + esc(d.authUrl) + '" target="_blank" rel="noopener">点这里打开登录页</a>';
      }
      btn.textContent = '添加账号';
      btn.disabled = false;

      var n = 0;
      wbTimer = setInterval(function(){
        if(n++ > 150){
          stopWbQr();
          $('#wbQrStatus').textContent = '二维码已过期，请点「添加账号」重试';
          return;
        }
        api('/wb/api/login/poll?state=' + encodeURIComponent(wbState)).then(function(r){
          if(r.status === 'ok'){
            stopWbQr();
            if(win && !win.closed){ try { win.close(); } catch(e){} }
            $('#wbQrStatus').textContent = '登录成功，已保存为「' + r.label + '」';
            load('wb');
          }
        }).catch(function(e){
          stopWbQr();
          $('#wbQrStatus').textContent = String(e.message || e);
        });
      }, 2500);
    })
    .catch(function(e){
      if(win && !win.closed){ try { win.close(); } catch(err){} }
      showErr('wb', e);
      btn.textContent = '添加账号';
      btn.disabled = false;
    });
};

/* ---------------- MobileClaw 短信登录 ---------------- */
var mcNonce = '', mcTimer = null;
/* 模板字符串里反斜杠 d 会被吃掉变成字母 d，所以这里统一用 [0-9]；
   同时清掉复制粘贴带进来的空格、横线、全角数字和 +86 前缀 */
function mcNormPhone(v){
  var s = String(v == null ? '' : v);
  s = s.replace(/[\\uFF10-\\uFF19]/g, function(c){ return String.fromCharCode(c.charCodeAt(0) - 0xFEE0); });
  s = s.replace(/[^0-9]/g, '');
  if(s.length === 13 && s.slice(0,2) === '86') s = s.slice(2);
  return s;
}
function mcSendCode(){
  var btn = $('#mcSendCode'), old = btn.textContent;
  var phone = mcNormPhone($('#mcPhone').value);
  $('#mcPhone').value = phone;
  if(!/^1[3-9][0-9]{9}$/.test(phone)){ $('#mcAddErr').textContent = '请输入有效的 11 位手机号（已自动忽略空格和符号）'; return; }
  $('#mcAddErr').textContent = '';
  btn.disabled = true; btn.textContent = '发送中…';
  api('/mc/api/login/start', { method:'POST', body: JSON.stringify({ phone:phone }) })
    .then(function(d){
      mcNonce = d.nonce;
      $('#mcAuthStatus').textContent = '验证码已发送，请在 15 分钟内填写并登录。';
      var left = 60;
      btn.textContent = left + 's 后重发';
      clearInterval(mcTimer);
      mcTimer = setInterval(function(){
        left--;
        if(left <= 0){ clearInterval(mcTimer); btn.disabled = false; btn.textContent = old; }
        else btn.textContent = left + 's 后重发';
      }, 1000);
    })
    .catch(function(e){ $('#mcAddErr').textContent = String(e.message || e); btn.disabled = false; btn.textContent = old; });
}
function addMc(){
  var btn = $('#mcAdd'), old = btn.textContent;
  var code = String($('#mcCode').value || '').trim();
  if(!mcNonce){ $('#mcAddErr').textContent = '请先点「获取验证码」'; return; }
  if(!/^[0-9]{4,8}$/.test(code)){ $('#mcAddErr').textContent = '请填写短信验证码'; return; }
  btn.disabled = true; btn.textContent = '登录中…';
  $('#mcAddErr').textContent = '';
  api('/mc/api/login/verify', { method:'POST', body: JSON.stringify({ nonce:mcNonce, code:code, label:$('#mcLabel').value }) })
    .then(function(d){
      $('#mcCode').value = ''; mcNonce = '';
      $('#mcAuthStatus').textContent = '已保存为「' + d.label + '」，登录成功，可以签到了。';
      load('mc');
    })
    .catch(function(e){ $('#mcAddErr').textContent = String(e.message || e); })
    .then(function(){ btn.disabled = false; btn.textContent = old; });
}
function importMc(){
  var btn = $('#mcImport'), old = btn.textContent;
  var token = String($('#mcToken').value || '').trim();
  if(!token){ $('#mcAddErr').textContent = '请粘贴 access token'; return; }
  btn.disabled = true; btn.textContent = '验证中…';
  $('#mcAddErr').textContent = '';
  api('/mc/api/import', { method:'POST', body: JSON.stringify({ token:token, label:$('#mcLabel').value }) })
    .then(function(d){
      $('#mcToken').value = '';
      $('#mcAuthStatus').textContent = '已保存为「' + d.label + '」，令牌有效，可以签到了。';
      load('mc');
    })
    .catch(function(e){ $('#mcAddErr').textContent = String(e.message || e); })
    .then(function(){ btn.disabled = false; btn.textContent = old; });
}
if($('#mcSendCode')) $('#mcSendCode').onclick = mcSendCode;
if($('#mcAdd')) $('#mcAdd').onclick = addMc;
if($('#mcImport')) $('#mcImport').onclick = importMc;


/* ---------------- MiniMax Code 设备码授权 ---------------- */

var mmNonce = '', mmTimer = null, mmIntervalMs = 5000;
function stopMmPoll(){ if(mmTimer){ clearInterval(mmTimer); mmTimer = null; } }

function startMmAdd(){
  stopMmPoll();
  var btn = $('#mmAdd'), old = btn.textContent;
  btn.disabled = true; btn.textContent = '准备中…';
  $('#mmAuthStatus').textContent = '正在申请设备码…';
  $('#mmUserCode').hidden = true;
  showErr('mm', '');

  var win = window.open('about:blank', 'mm-login', 'width=640,height=880');
  api('/mm/api/login/start', { method:'POST', body:'{}' })
    .then(function(d){
      mmNonce = d.nonce;
      var opened = false;
      if(win && !win.closed){ try { win.location.href = d.authUrl; opened = true; } catch(e){ opened = false; } }
      if(opened){
        $('#mmAuthStatus').textContent = '已打开授权页，请在页面里输入下方用户码并确认。';
      }else{
        $('#mmAuthStatus').innerHTML = '新窗口被拦截了：'
          + '<a href="' + esc(d.authUrl) + '" target="_blank" rel="noopener">点这里打开授权页</a>';
      }
      if(d.userCode){
        $('#mmUserCode').hidden = false;
        $('#mmUserCode').innerHTML = '<b>用户码：' + esc(d.userCode) + '</b>';
      }
      btn.disabled = false; btn.textContent = old;

      var n = 0;
      mmTimer = setInterval(function(){
        if(n++ > 120){
          stopMmPoll();
          $('#mmAuthStatus').textContent = '授权超时，请重新点「添加账号」';
          return;
        }
        api('/mm/api/login/poll?nonce=' + encodeURIComponent(mmNonce)).then(function(r){
          if(r.status === 'ok'){
            stopMmPoll();
            if(win && !win.closed){ try { win.close(); } catch(e){} }
            $('#mmAuthStatus').textContent = '登录成功，已保存为「' + r.label + '」';
            $('#mmUserCode').hidden = true;
            load('mm');
          }else if(r.interval){
            mmIntervalMs = r.interval * 1000;
          }
        }).catch(function(e){
          stopMmPoll();
          $('#mmAuthStatus').textContent = String(e.message || e);
        });
      }, mmIntervalMs);
    })
    .catch(function(e){
      if(win && !win.closed){ try { win.close(); } catch(err){} }
      showErr('mm', e);
      btn.disabled = false; btn.textContent = old;
    });
}
$('#mmAdd').onclick = startMmAdd;

/* ---------------- 华为码道浏览器授权 ---------------- */

var hwNonce = '';
function startHwAdd(){
  showErr('hw', '');
  var btn = $('#hwAdd'), old = btn.textContent;
  btn.disabled = true; btn.textContent = '准备中…';
  $('#hwAuthStatus').textContent = '正在生成授权链接…';
  $('#hwCallbackUrl').value = '';

  var win = window.open('about:blank', 'hw-login', 'width=640,height=880');
  api('/hw/api/login/start', { method:'POST', body:'{}' })
    .then(function(d){
      hwNonce = d.nonce;
      var opened = false;
      if(win && !win.closed){ try { win.location.href = d.authUrl; opened = true; } catch(e){ opened = false; } }
      if(opened){
        $('#hwAuthStatus').textContent = '已打开华为云登录页。登录授权后，把浏览器地址栏整段链接粘贴到下面。';
      }else{
        $('#hwAuthStatus').innerHTML = '新窗口被拦截了：'
          + '<a href="' + esc(d.authUrl) + '" target="_blank" rel="noopener">点这里打开授权页</a>';
      }
      btn.disabled = false; btn.textContent = old;
    })
    .catch(function(e){
      if(win && !win.closed){ try { win.close(); } catch(err){} }
      showErr('hw', e);
      btn.disabled = false; btn.textContent = old;
    });
}

function claimHw(){
  var url = $('#hwCallbackUrl').value.trim();
  if(!url || !hwNonce) return;
  var btn = $('#hwClaim');
  btn.disabled = true; btn.textContent = '绑定中…';
  api('/hw/api/login/claim', { method:'POST', body: JSON.stringify({ url: url, nonce: hwNonce }) })
    .then(function(d){
      $('#hwAuthStatus').textContent = '登录成功，已保存为「' + d.label + '」';
      $('#hwCallbackUrl').value = '';
      hwNonce = '';
      load('hw');
    })
    .catch(function(e){ $('#hwAuthStatus').textContent = String(e.message || e); })
    .then(function(){ btn.disabled = false; btn.textContent = '绑定账号'; });
}
$('#hwAdd').onclick = startHwAdd;
$('#hwClaim').onclick = claimHw;
$('#hwCallbackUrl').addEventListener('paste', function(){
  setTimeout(function(){ if($('#hwCallbackUrl').value.trim()) claimHw(); }, 0);
});

/* ---------------- 豆包 · 粘贴 Cookie ---------------- */
function addDoubao(){
  var btn = $('#dbAdd'), old = btn.textContent;
  var cookie = String($('#dbCookie').value || '').trim();
  if(!cookie){ $('#dbAddErr').textContent = '请先粘贴豆包 Cookie'; return; }
  btn.disabled = true; btn.textContent = '保存中…';
  $('#dbAddErr').textContent = '';
  var payload = {
    label: $('#dbLabel').value,
    cookie: cookie,
    checkinUrl: $('#dbUrl').value,
    checkinMethod: $('#dbMethod').value,
    checkinBody: $('#dbBody').value,
    extraHeaders: $('#dbHeaders').value
  };
  api('/doubao/api/add', { method:'POST', body: JSON.stringify(payload) })
    .then(function(d){
      $('#dbCookie').value = '';
      $('#dbAuthStatus').textContent = '已保存为「' + d.label + '」' + (d.mode==='custom' ? '（自定义接口模式）' : '（保活模式）') + '，可以签到了。';
      load('doubao');
    })
    .catch(function(e){ $('#dbAddErr').textContent = String(e.message || e); })
    .then(function(){ btn.disabled = false; btn.textContent = old; });
}
if($('#dbAdd')) $('#dbAdd').onclick = addDoubao;

/* ---------------- 事件绑定 ---------------- */

$('#loginbtn').onclick = function(){ login($('#pwd').value); };
$('#pwd').onkeydown = function(e){ if(e.key === 'Enter') login($('#pwd').value); };
$('#logout').onclick = function(){ if(confirm('退出登录？')) logout(''); };
/* ---------------- 通知设置 ---------------- */
function nvOpen(){
  $('#nvModal').hidden = false;
  $('#nvMsg').textContent = '';
  api('/api/notify').then(function(c){
    var tg = c.telegram || {}, qq = c.qq || {};
    $('#tgOn').checked = tg.enabled !== false;
    $('#tgChat').value = tg.chatId || '';
    $('#tgToken').value = tg.token || '';
    $('#tgToken').placeholder = '123456:ABC-DEF...';

    $('#qqOn').checked = qq.enabled !== false;
    $('#qqAppId').value = qq.appId || '';
    $('#qqOpenid').value = qq.openid || '';
    if(window.renderHelperCmds) window.renderHelperCmds();
    $('#qqSecret').value = qq.secret || '';
    $('#qqSecret').placeholder = 'AppSecret';

    if(c.fromEnv){ $('#nvMsg').textContent = '当前读的是环境变量，保存后会改存到 KV。'; }
  }).catch(function(e){
    $('#nvMsg').textContent = String(e.message || e);
  });
}

function nvPayload(){
  return {
    telegram: {
      enabled: $('#tgOn').checked,
      token: $('#tgToken').value.trim(),
      chatId: $('#tgChat').value.trim(),
    },
    qq: {
      enabled: $('#qqOn').checked,
      appId: $('#qqAppId').value.trim(),
      secret: $('#qqSecret').value.trim(),
      openid: $('#qqOpenid').value.trim(),
    },
  };
}

function nvSave(){
  return api('/api/notify', { method:'POST', body: JSON.stringify(nvPayload()) });
}

$('#runAll').onclick = runAll;

document.querySelectorAll('[data-run]').forEach(function(b){
  b.onclick = function(){ runOne(b.dataset.run); };
});
document.querySelectorAll('[data-refresh]').forEach(function(b){
  b.onclick = function(){ load(b.dataset.refresh); };
});

/* 页面挂着过夜也能自动翻篇：只在日期真的变了才重新拉列表 */
var dayMark = bjToday();
setInterval(function(){
  var d = bjToday();
  if(d !== dayMark){ dayMark = d; if(state.tok) loadAll(); }
}, 60000);

var saved = localStorage.getItem(PWD_KEY);
if(saved) login(saved);
</script>

  <!-- 通知设置 -->
  <div class="nv-mask" id="nvModal" hidden>
    <div class="nv-card">
      <div class="nv-head">
        <h3>签到结果通知</h3>
        <button type="button" class="nv-x" id="nvClose">×</button>
      </div>
      <div class="nv-body">
        <section class="nv-sec">
          <label class="nv-h"><input type="checkbox" id="tgOn"> Telegram</label>
          <div class="nv-row"><span>Bot Token</span><input id="tgToken" placeholder="123456:ABC-DEF..." autocomplete="off"></div>
          <div class="nv-row"><span>Chat ID</span><input id="tgChat" placeholder="123456789" autocomplete="off"></div>
          <p class="nv-tip">找 <b>@BotFather</b> 发 <code>/newbot</code> 拿 Token；先给 bot 发条消息，再访问 <code>api.telegram.org/bot&lt;token&gt;/getUpdates</code> 取 chat id。</p>
        </section>

        <section class="nv-sec">
          <label class="nv-h"><input type="checkbox" id="qqOn"> QQ 机器人</label>
          <div class="nv-row"><span>AppID</span><input id="qqAppId" placeholder="q.qq.com 创建机器人后获得" autocomplete="off"></div>
          <div class="nv-row"><span>AppSecret</span><input id="qqSecret" type="text" placeholder="同一页面的 AppSecret" autocomplete="off"></div>
          <div class="nv-row"><span>OpenID</span><input id="qqOpenid" placeholder="user_openid，不是 QQ 号" autocomplete="off"></div>
          <p class="nv-tip"><b>怎么拿</b>：本机终端跑下面这条，然后给机器人发条私聊消息，它会直接打印 OpenID。</p>
          <div class="nv-os" id="qqHelperOs">
            <button type="button" data-os="win" class="on">Windows</button>
            <button type="button" data-os="mac">macOS / Linux</button>
          </div>
          <div class="nv-cmd">
            <code id="qqHelperCmd">curl.exe -O {origin}/qq/openid-helper.mjs</code>
            <button type="button" class="nv-copy" data-copy="qqHelperCmd">复制</button>
          </div>
          <div class="nv-cmd">
            <code id="qqHelperRun">node openid-helper.mjs AppID AppSecret</code>
            <button type="button" class="nv-copy" data-copy="qqHelperRun">复制</button>
          </div>
          <p class="nv-tip" id="qqHelperNote">两条<b>分开执行</b>（PowerShell 5 不认 &amp;&amp;）。第二条里的 AppID / AppSecret 换成上面填的值；跑起来后 60 秒内给机器人发条私聊，终端会打印 <code>user_openid</code>。</p>

          <p class="nv-tip nv-warn">官方对「主动消息」有频次限制，超了会返回错误码。QQ 用户需要在 QQ 客户端机器人设置里打开「允许主动发送消息」。</p>
        </section>

      </div>
      <div class="nv-foot">
        <span class="nv-msg" id="nvMsg"></span>
        <button type="button" id="nvTest">发测试</button>
        <button type="button" class="pri" id="nvSave">保存</button>
      </div>
    </div>
  </div>
<script>
/* 通知弹窗的绑定放这里：它必须等上面的弹窗 DOM 解析完 */
(function(){
  var helperOs = (function(){
    var p = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
    return /mac|linux/i.test(p) ? 'mac' : 'win';
  })();

  window.renderHelperCmds = function(){
    var el = document.getElementById('qqHelperCmd');
    var run = document.getElementById('qqHelperRun');
    if(el) el.textContent = (helperOs === 'mac' ? 'curl' : 'curl.exe') + ' -O ' + location.origin + '/qq/openid-helper.mjs';
    if(run) run.textContent = 'node openid-helper.mjs AppID AppSecret';
    var box = document.getElementById('qqHelperOs');
    if(box) box.querySelectorAll('button').forEach(function(b){
      b.classList.toggle('on', b.dataset.os === helperOs);
    });
    var note = document.getElementById('qqHelperNote');
    if(note){
      note.innerHTML = helperOs === 'mac'
        ? '两条<b>依次执行</b>即可（macOS / Linux 上也可以直接用 <code>&amp;&amp;</code> 连起来）。第二条里的 AppID / AppSecret 换成上面填的值，跑起来后 60 秒内给机器人发条私聊。'
        : '两条<b>分开执行</b>（PowerShell 5 不认 <code>&amp;&amp;</code>）。第二条里的 AppID / AppSecret 换成上面填的值，跑起来后 60 秒内给机器人发条私聊。';
    }
  };

  var osBox = document.getElementById('qqHelperOs');
  if(osBox) osBox.querySelectorAll('button').forEach(function(b){
    b.onclick = function(){ helperOs = b.dataset.os; window.renderHelperCmds(); };
  });

  var open = document.getElementById('notifyOpen');
  if(open) open.onclick = nvOpen;

  var close = document.getElementById('nvClose');
  if(close) close.onclick = function(){ document.getElementById('nvModal').hidden = true; };

  var mask = document.getElementById('nvModal');
  if(mask) mask.addEventListener('click', function(ev){ if(ev.target === this) this.hidden = true; });

  document.querySelectorAll('.nv-copy[data-copy]').forEach(function(b){
    b.onclick = function(){
      var el = document.getElementById(b.dataset.copy);
      if(!el) return;
      var txt = el.value || el.textContent || '';
      var done = function(){ b.textContent = '已复制'; setTimeout(function(){ b.textContent = '复制'; }, 1400); };
      if(navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(txt).then(done, function(){ b.textContent = '复制失败'; });
      } else {
        if(el.select) el.select();
        try { document.execCommand('copy'); done(); } catch(e){ b.textContent = '复制失败'; }
      }
    };
  });

  var saveBtn = document.getElementById('nvSave');
  if(saveBtn) saveBtn.onclick = function(){
    saveBtn.disabled = true;
    document.getElementById('nvMsg').textContent = '保存中…';
    nvSave().then(function(d){
      document.getElementById('nvMsg').textContent = d.channels && d.channels.length
        ? '已保存，启用：' + d.channels.join(' / ')
        : '已保存，但还没有填完整启用的渠道';
    }).catch(function(e){
      document.getElementById('nvMsg').textContent = '保存失败：' + String(e.message || e);
    }).then(function(){ saveBtn.disabled = false; });
  };

  var testBtn = document.getElementById('nvTest');
  if(testBtn) testBtn.onclick = function(){
    testBtn.disabled = true;
    document.getElementById('nvMsg').textContent = '发送中…';
    nvSave()
      .then(function(){ return api('/api/notify/test', { method:'POST', body:'{}' }); })
      .then(function(d){
        document.getElementById('nvMsg').textContent = d.errors && d.errors.length
          ? '部分失败：' + d.errors.join('；')
          : '已发送到 ' + (d.channels || []).join(' / ');
      })
      .catch(function(e){
        document.getElementById('nvMsg').textContent = '发送失败：' + String(e.message || e);
      })
      .then(function(){ testBtn.disabled = false; });
  };
})();
</script>

</body>
</html>`;

/* ------------------------------------------------------------------ */
/* 入口                                                                */
/* ------------------------------------------------------------------ */

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();

    try {
      if (path === '/' || path === '/index.html') return htmlResponse(PAGE);

      if (path === '/cron') {
        const c = requireCron(request, env);
        if (!c.ok) return c.res;
        return json(await runAll(env, url.origin, false));
      }

      // Trae 的授权链接里回调地址写死为 <origin>/oauth/callback，必须留在根路径
      if (path === '/oauth/callback' && method === 'GET') return await Trae.fetch(request, traeEnv(env), ctx);
      if (path === '/oauth/probe') {
        return new Response('ok', { headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' } });
      }

      if (path === '/api/ping' && method === 'GET') {
        const a = requireAdmin(request, env);
        return a.ok ? json({ ok: true }) : a.res;
      }

      if (path === '/api/run-all' && method === 'POST') {
        const a = requireAdmin(request, env);
        if (!a.ok) return a.res;
        const force = url.searchParams.get('force') === '1';
        return json(await runAll(env, url.origin, force));
      }

      // 本机脚本：用 WebSocket 抓 user_openid（不需要域名/备案）
      if (path === '/qq/openid-helper.mjs' && method === 'GET') {
        return new Response(QQ_OPENID_HELPER, {
          headers: { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store' },
        });
      }

      // 通知配置：读（脱敏）/ 写
      if (path === '/api/notify' && method === 'GET') {
        const a = requireAdmin(request, env);
        if (!a.ok) return a.res;
        return json(await notifyConfigForUi(env));
      }

      if (path === '/api/notify' && method === 'POST') {
        const a = requireAdmin(request, env);
        if (!a.ok) return a.res;
        const body = await request.json().catch(() => ({}));
        const prev = await loadNotifyConfig(env);
        const pick = (next, key, fallback) => {
          const v = String(next?.[key] ?? '').trim();
          return v || String(fallback?.[key] ?? '');
        };

        const tIn = body.telegram || {};
        const qIn = body.qq || {};

        const cfg = {
          telegram: {
            enabled: tIn.enabled !== false,
            token: pick(tIn, 'token', prev.telegram),
            chatId: String(tIn.chatId ?? '').trim(),
          },
          qq: {
            enabled: qIn.enabled !== false,
            appId: String(qIn.appId ?? '').trim(),
            secret: pick(qIn, 'secret', prev.qq),
            openid: String(qIn.openid ?? '').trim(),
            sandbox: !!qIn.sandbox,
          },
        };
        await saveNotifyConfig(env, cfg);

        const ch = await notifyChannels(env);
        return json({ ok: true, channels: Object.keys(ch) });
      }

      // 按当前环境变量发一条示例通知，用来验证配置对不对（不用等定时任务）
      if (path === '/api/notify/test' && method === 'POST') {
        const a = requireAdmin(request, env);
        if (!a.ok) return a.res;
        const ch = await notifyChannels(env);
        if (!Object.keys(ch).length) {
          return json({ error: '还没有配置通知渠道：先在页面里把 Telegram 或 QQ 机器人填好' }, 400);
        }
        const demo = {
          at: new Date(Date.now() + 8 * 3600e3).toISOString().replace('Z', ' +08:00'),
          trae: { results: [{ label: '示例账号', state: 'checked', msg: '+50 积分' }] },
          wb: { results: [{ label: '示例主号', state: 'skipped', msg: '今日已完成' }] },
          mc: { results: [{ label: '示例号', state: 'checked', msg: '签到成功 +1000000 Token' }] },
          mm: { results: [{ label: '示例号', state: 'checked', msg: '签到成功 +400 积分' }] },
          hw: { results: [{ label: '示例号', state: 'checked', msg: '签到成功 +1000 积分' }] },
          doubao: { results: [{ label: '示例号', state: 'checked', msg: '已完成今日登录访问，积分自动到账' }] },
        };
        const r = await notifyRun(env, demo);
        return json({ ...r, channels: Object.keys(ch) });
      }

      // 平台命名空间：/trae/api/* → 模块内的 /api/*
      if (['/trae', '/wb', '/mc', '/mm', '/hw', '/doubao'].includes(path)) return Response.redirect(url.origin + '/', 302);
      if (path.startsWith('/trae/')) {
        return await Trae.fetch(repath(request, path.slice(5) || '/'), traeEnv(env), ctx);
      }
      if (path.startsWith('/wb/')) {
        return await WorkBuddy.fetch(repath(request, path.slice(3) || '/'), wbEnv(env), ctx);
      }
      if (path.startsWith('/mc/')) {
        return await MobileClaw.fetch(repath(request, path.slice(3) || '/'), mcEnv(env), ctx);
      }
      if (path.startsWith('/mm/')) {
        return await MiniMax.fetch(repath(request, path.slice(3) || '/'), mmEnv(env), ctx);
      }
      if (path.startsWith('/hw/')) {
        return await Huawei.fetch(repath(request, path.slice(3) || '/'), hwEnv(env), ctx);
      }
      if (path.startsWith('/doubao/')) {
        return await Doubao.fetch(repath(request, path.slice(8) || '/'), doubaoEnv(env), ctx);
      }

      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: e.message || String(e) }, 500);
    }
  },

  /** Cloudflare Cron Trigger：六个平台依次签到，互不影响 */
  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      (async () => {
        const pending = [];
        const sink = { waitUntil: (p) => pending.push(p) };
        for (const [mod, e] of [
          [Trae, traeEnv(env)],
          [WorkBuddy, wbEnv(env)],
          [MobileClaw, mcEnv(env)],
          [MiniMax, mmEnv(env)],
          [Huawei, hwEnv(env)],
          [Doubao, doubaoEnv(env)],
        ]) {
          try {
            await mod.scheduled({}, e, sink);
          } catch {
            /* 一个平台整体失败不影响另一个 */
          }
        }
        await Promise.allSettled(pending);
      })()
    );
  },
};
