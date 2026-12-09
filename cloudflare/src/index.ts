// WorkBuddy Check-in Panel — Cloudflare Workers (fixed version)
// - Admin auth: SHA-256 password hash + hashed session tokens in KV
// - All /api/* except /api/health and /api/auth/* require a session
// - Tokens are AES-GCM encrypted at rest when TOKEN_ENCRYPTION_KEY is set
// - Cron / manual runs do the full flow: refresh -> status -> daily check-in
//   -> compensation / gift benefits -> credits balance (same as panel/intl_client.py)
// - /api/accounts/export.json returns only the Magpie format, never raw vault rows
// - OAuth state is stored server-side in KV, never signed into the login_id

export interface Env {
  ASSETS: Fetcher;
  PANEL_KV?: KVNamespace;
  ADMIN_PASSWORD_HASH?: string;
  TOKEN_ENCRYPTION_KEY?: string;
  WB_INIT_PASSWORD?: string;
}

interface Account {
  id: string;
  label: string;
  phone?: string;
  email?: string;
  uid?: string;
  uin?: string;
  nickname?: string;
  domain?: string;
  enterprise_id?: string;
  access_token: string;
  refresh_token: string;
  expires_at_ms?: number;
  refresh_expires_at_ms?: number;
  enabled: boolean;
  last_status?: string;
  last_message?: string;
  last_credits?: number;
  last_summary?: Record<string, unknown>;
  last_run_at?: string;
  updated_at?: string;
  added_at?: string;
}

interface RunRecord {
  id: string;
  started_at: string;
  finished_at?: string;
  status: "running" | "success" | "partial" | "failed" | "cancelled";
  trigger_type?: string;
  mode?: string;
  target_masked?: string;
  total_accounts?: number;
  ok_accounts?: number;
  fail_accounts?: number;
  duration_sec?: number;
  summary: string;
  logs: string[];
}

const GLOBAL_BASE = "https://www.workbuddy.ai";
const CODEBUDDY_AI_BASE = "https://www.codebuddy.ai";
const API_PREFIX = "/v2/plugin";
const CLIENT_UA = "CLI/2.63.2 CodeBuddy/2.63.2";
const OAUTH_TTL_SEC = 600;
const SESSION_TTL_SEC = 7 * 24 * 3600;
const MAX_LOGIN_FAILURES = 5;
const LOGIN_WINDOW_MS = 5 * 60 * 1000;
const SESSION_COOKIE = "wb_panel_session";

const DEFAULT_SCHEDULES = [
  { id: "sch-morning", name: "Morning check-in", time: "07:00", mode: "full", enabled: true },
  { id: "sch-noon", name: "Midday catch-up", time: "12:00", mode: "full", enabled: true },
  { id: "sch-night", name: "Night window", time: "23:30", mode: "full", enabled: true },
];

const memStore = new Map<string, string>();

// ---------- KV with in-memory fallback (ephemeral, warns in /api/health) ----------
async function kvGet(env: Env, key: string): Promise<string | null> {
  if (env.PANEL_KV) return env.PANEL_KV.get(key);
  return memStore.get(key) ?? null;
}
async function kvPut(env: Env, key: string, val: string, ttlSec?: number): Promise<void> {
  if (env.PANEL_KV) {
    if (ttlSec) await env.PANEL_KV.put(key, val, { expirationTtl: ttlSec });
    else await env.PANEL_KV.put(key, val);
  } else {
    memStore.set(key, val);
  }
}
async function kvDelete(env: Env, key: string): Promise<void> {
  if (env.PANEL_KV) await env.PANEL_KV.delete(key);
  else memStore.delete(key);
}

// ---------- small helpers ----------
function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extraHeaders },
  });
}
function b64EncodeBytes(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function b64DecodeBytes(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function sanitizeLog(line: string): string {
  return String(line || "")
    .replace(/eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/g, "<token masked>")
    .replace(/(Bearer\s+)[A-Za-z0-9_\-.]{16,}/gi, "$1<token masked>")
    .slice(0, 4000);
}
function formatShanghai(ms: number): string {
  if (!ms || ms <= 0) return "";
  try {
    return new Intl.DateTimeFormat("en-CA", {
      timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", hour12: false,
    }).format(new Date(ms)).replace(",", "");
  } catch {
    return new Date(ms).toISOString();
  }
}
function decodeJwtPayload(token: string): Record<string, unknown> {
  try {
    const parts = token.split(".");
    if (parts.length < 2) return {};
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    return JSON.parse(atob(padded)) as Record<string, unknown>;
  } catch {
    return {};
  }
}

// ---------- admin password ----------
// ADMIN_PASSWORD_HASH is the hex SHA-256 of the password, or "sha256:<hex>".
// Compute it locally, never commit a password:  echo -n 'mat-khau' | sha256sum
// WB_INIT_PASSWORD is only a first-boot fallback; set the hash secret instead.
async function getAdminHash(env: Env): Promise<string | null> {
  // KV first: a password changed in the panel writes admin_hash to KV.
  // The env secret is only the first-boot fallback. If the env secret
  // kept priority, a changed password would be saved but never used
  // for login (the old password would keep working instead).
  const stored = await kvGet(env, "admin_hash");
  if (stored) return stored.trim();
  const fromEnv = (env.ADMIN_PASSWORD_HASH || "").trim();
  if (fromEnv) return fromEnv;
  if (env.WB_INIT_PASSWORD) return "sha256:" + (await sha256Hex(env.WB_INIT_PASSWORD));
  return null;
}
async function verifyPassword(env: Env, password: string): Promise<boolean> {
  const hash = await getAdminHash(env);
  if (!hash || !password) return false;
  const clean = hash.replace(/^sha256:/, "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) return false;
  const computed = await sha256Hex(password);
  return timingSafeEqual(computed, clean);
}
async function setAdminPassword(env: Env, password: string): Promise<void> {
  const hex = await sha256Hex(password);
  await kvPut(env, "admin_hash", "sha256:" + hex);
}

// ---------- sessions ----------
function parseSessionCookie(request: Request): string {
  const cookie = request.headers.get("Cookie") || "";
  const m = cookie.match(/(?:^|;\s*)wb_panel_session=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}
function sessionCookieHeader(token: string, maxAge: number): string {
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=${maxAge}`;
}
async function createSession(env: Env): Promise<string> {
  const raw = crypto.randomUUID() + "-" + b64EncodeBytes(crypto.getRandomValues(new Uint8Array(16))).replace(/[^A-Za-z0-9]/g, "");
  const hash = await sha256Hex(raw);
  await kvPut(env, `session:${hash}`, JSON.stringify({ expires_at: Date.now() + SESSION_TTL_SEC * 1000, created_at: Date.now() }), SESSION_TTL_SEC);
  return raw;
}
async function verifySession(env: Env, request: Request): Promise<boolean> {
  const raw = parseSessionCookie(request);
  if (!raw) return false;
  const hash = await sha256Hex(raw);
  const stored = await kvGet(env, `session:${hash}`);
  if (!stored) return false;
  try {
    const data = JSON.parse(stored) as { expires_at?: number };
    return Boolean(data.expires_at && data.expires_at > Date.now());
  } catch {
    return false;
  }
}
async function deleteSession(env: Env, request: Request): Promise<void> {
  const raw = parseSessionCookie(request);
  if (raw) await kvDelete(env, `session:${await sha256Hex(raw)}`);
}
async function deleteAllSessions(env: Env): Promise<void> {
  if (env.PANEL_KV) {
    const listed = await env.PANEL_KV.list({ prefix: "session:" });
    for (const k of listed.keys) await env.PANEL_KV.delete(k.name);
  } else {
    for (const k of [...memStore.keys()]) if (k.startsWith("session:")) memStore.delete(k);
  }
}
function clientIp(request: Request): string {
  return (request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For")?.split(",")[0] || "unknown").trim().slice(0, 64);
}
function requireCsrf(request: Request): boolean {
  return request.headers.get("X-Requested-With")?.trim().toLowerCase() === "fetch";
}

// ---------- token encryption at rest (AES-GCM, key from secret) ----------
async function getEncKey(env: Env): Promise<CryptoKey | null> {
  const raw = (env.TOKEN_ENCRYPTION_KEY || "").trim();
  if (!raw) return null;
  let bytes: Uint8Array;
  try {
    const decoded = b64DecodeBytes(raw.replace(/\s/g, ""));
    if (decoded.length === 32) bytes = decoded;
    else throw new Error("not 32 bytes");
  } catch {
    if (/^[0-9a-fA-F]{64}$/.test(raw)) {
      bytes = new Uint8Array(32);
      for (let i = 0; i < 32; i++) bytes[i] = parseInt(raw.slice(i * 2, i * 2 + 2), 16);
    } else {
      // Passphrase fallback: derive a 32-byte key with SHA-256.
      bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw)));
    }
  }
  return crypto.subtle.importKey("raw", bytes as BufferSource, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
async function encryptToken(env: Env, key: CryptoKey | null, plain: string): Promise<string> {
  if (!plain) return "";
  if (!key) return plain; // legacy plaintext until a key is configured
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plain)));
  const combined = new Uint8Array(iv.length + cipher.length);
  combined.set(iv, 0);
  combined.set(cipher, iv.length);
  return "enc:v1:" + b64EncodeBytes(combined);
}
async function decryptToken(env: Env, key: CryptoKey | null, stored: string): Promise<string> {
  if (!stored) return "";
  if (!stored.startsWith("enc:v1:")) return stored; // legacy plaintext row
  if (!key) return ""; // encrypted row but no key configured: treat as unusable, never leak it
  try {
    const combined = b64DecodeBytes(stored.slice("enc:v1:".length));
    const iv = combined.slice(0, 12);
    const cipher = combined.slice(12);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher as BufferSource);
    return new TextDecoder().decode(plain);
  } catch {
    return "";
  }
}

// ---------- accounts / runs storage (tokens decrypted only in memory) ----------
async function getAccounts(env: Env): Promise<Account[]> {
  const raw = await kvGet(env, "accounts");
  if (!raw) return [];
  let rows: Account[];
  try {
    rows = JSON.parse(raw) as Account[];
    if (!Array.isArray(rows)) return [];
  } catch {
    return [];
  }
  const key = await getEncKey(env);
  const out: Account[] = [];
  for (const r of rows) {
    out.push({
      ...r,
      access_token: await decryptToken(env, key, String(r.access_token || "")),
      refresh_token: await decryptToken(env, key, String(r.refresh_token || "")),
    });
  }
  return out;
}
async function saveAccounts(env: Env, accounts: Account[]): Promise<void> {
  const key = await getEncKey(env);
  const rows: Account[] = [];
  for (const a of accounts) {
    rows.push({
      ...a,
      access_token: await encryptToken(env, key, String(a.access_token || "")),
      refresh_token: await encryptToken(env, key, String(a.refresh_token || "")),
    });
  }
  await kvPut(env, "accounts", JSON.stringify(rows));
}
async function getRuns(env: Env): Promise<RunRecord[]> {
  const raw = await kvGet(env, "runs");
  if (!raw) return [];
  try {
    const rows = JSON.parse(raw) as RunRecord[];
    return Array.isArray(rows) ? rows : [];
  } catch {
    return [];
  }
}
async function saveRuns(env: Env, runs: RunRecord[]): Promise<void> {
  await kvPut(env, "runs", JSON.stringify(runs.slice(0, 30)));
}

// ---------- WorkBuddy global API (mirrors panel/intl_client.py) ----------
class IntlError extends Error {}
class IntlAuthError extends IntlError {}

function baseForDomain(domain: string): string {
  const host = String(domain || "").trim().toLowerCase();
  if (host === "codebuddy.ai" || host.endsWith(".codebuddy.ai")) return CODEBUDDY_AI_BASE;
  return GLOBAL_BASE;
}
function num(v: unknown): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}
async function parseEnvelope(resp: Response): Promise<Record<string, unknown>> {
  let envJson: Record<string, unknown>;
  try {
    envJson = (await resp.json()) as Record<string, unknown>;
  } catch {
    throw new IntlError(`WorkBuddy returned non-JSON content (HTTP ${resp.status})`);
  }
  if (!envJson || typeof envJson !== "object") throw new IntlError(`WorkBuddy returned unexpected content (HTTP ${resp.status})`);
  if (resp.status === 401 || resp.status === 403) throw new IntlAuthError("WorkBuddy rejected the current credentials; sign in again");
  const code = envJson.code;
  if (resp.status >= 400 || (code !== 0 && code !== 200)) {
    const msg = String(envJson.msg || envJson.message || envJson.error || "").slice(0, 200);
    throw new IntlError(msg || `WorkBuddy request failed (HTTP ${resp.status})`);
  }
  const data = envJson.data;
  return (data && typeof data === "object" ? data : {}) as Record<string, unknown>;
}
async function postJson(url: string, headers: Record<string, string>, body: Record<string, unknown>): Promise<Record<string, unknown>> {
  let resp: Response;
  try {
    resp = await fetch(url, { method: "POST", headers, body: JSON.stringify(body || {}), signal: AbortSignal.timeout(30000) });
  } catch (e) {
    throw new IntlError(`Cannot reach WorkBuddy service (${e instanceof Error ? e.constructor.name : "NetworkError"})`);
  }
  return parseEnvelope(resp);
}
async function getJson(url: string, headers: Record<string, string>): Promise<Record<string, unknown>> {
  let resp: Response;
  try {
    resp = await fetch(url, { method: "GET", headers, signal: AbortSignal.timeout(30000) });
  } catch (e) {
    throw new IntlError(`Cannot reach WorkBuddy service (${e instanceof Error ? e.constructor.name : "NetworkError"})`);
  }
  return parseEnvelope(resp);
}
function billingHeaders(acct: Account): Record<string, string> {
  const h: Record<string, string> = {
    Authorization: `Bearer ${acct.access_token || ""}`,
    Accept: "application/json",
    "Content-Type": "application/json",
  };
  if (acct.uid) h["X-User-Id"] = String(acct.uid);
  if (acct.enterprise_id) {
    h["X-Enterprise-Id"] = String(acct.enterprise_id);
    h["X-Tenant-Id"] = String(acct.enterprise_id);
  }
  if (acct.domain) h["X-Domain"] = String(acct.domain);
  return h;
}
async function refreshAccount(acct: Account): Promise<Account> {
  const refreshToken = String(acct.refresh_token || "");
  if (!refreshToken) throw new IntlAuthError("Account has no refresh token; sign in globally again");
  const base = baseForDomain(acct.domain || "");
  const headers: Record<string, string> = {
    Accept: "application/json, text/plain, */*",
    "X-Requested-With": "XMLHttpRequest",
    Origin: base,
    Referer: `${base}/`,
    "User-Agent": CLIENT_UA,
    "X-Refresh-Token": refreshToken,
    "X-Auth-Refresh-Source": "workbuddy",
  };
  if (acct.enterprise_id) headers["X-Enterprise-Id"] = String(acct.enterprise_id);
  let data: Record<string, unknown>;
  try {
    data = await postJson(`${base}${API_PREFIX}/auth/token/refresh`, headers, {});
  } catch (e) {
    if (e instanceof IntlAuthError) throw e;
    throw new IntlAuthError(`Token refresh failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  const accessToken = String(data.accessToken || "");
  if (!accessToken) throw new IntlAuthError("Token refresh returned no access token; sign in globally again");
  const out = { ...acct, access_token: accessToken };
  const newRt = String(data.refreshToken || "");
  if (newRt) out.refresh_token = newRt;
  const expiresIn = num(data.expiresIn ?? data.expires_in);
  if (expiresIn > 0) out.expires_at_ms = Date.now() + Math.floor(expiresIn * 1000);
  if (data.domain) out.domain = String(data.domain);
  return out;
}
async function ensureFresh(acct: Account): Promise<Account> {
  const exp = Number(acct.expires_at_ms || 0);
  if (exp > Date.now() + 60000 && acct.access_token) return { ...acct };
  return refreshAccount(acct);
}
function extractIdentity(...sources: unknown[]): { uid: string; uin: string; nickname: string; email: string; enterprise_id: string; domain: string } {
  const found: Array<[string, string]> = [];
  const walk = (value: unknown, key: string, depth: number): void => {
    if (depth > 4 || value == null) return;
    if (typeof value === "string" || typeof value === "number") {
      found.push([String(key || "").toLowerCase(), String(value)]);
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) walk(item, key, depth + 1);
      return;
    }
    if (typeof value === "object") {
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) walk(v, k, depth + 1);
    }
  };
  for (const s of sources) walk(s, "", 0);
  const byKey = (...keys: string[]): string => {
    for (const key of keys) {
      for (const [k, v] of found) if (k === key && v.trim()) return v.trim();
    }
    return "";
  };
  let email = byKey("email", "mail", "useremail", "accountemail", "emailaddress");
  if (!email) {
    for (const [, v] of found) if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.trim())) { email = v.trim(); break; }
  }
  return {
    uid: byKey("uid", "userid", "user_id", "sub", "uin", "id"),
    uin: byKey("uin"),
    nickname: byKey("nickname", "displayname", "display_name", "name", "username", "user_name", "accountname", "account_name", "realname", "real_name"),
    email,
    enterprise_id: byKey("enterpriseid", "enterprise_id", "tenantid", "tenant_id"),
    domain: byKey("domain"),
  };
}
async function fetchProfile(base: string, accessToken: string, domain: string): Promise<Record<string, unknown>> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${accessToken}`,
    Accept: "application/json, text/plain, */*",
    "X-Requested-With": "XMLHttpRequest",
    Origin: base,
    Referer: `${base}/`,
    "User-Agent": CLIENT_UA,
  };
  if (domain) headers["X-Domain"] = domain;
  try {
    return await getJson(`${base}${API_PREFIX}/login/account`, headers);
  } catch {
    return {};
  }
}
async function fetchCheckinStatus(acct: Account): Promise<{ active: boolean; today_checked_in: boolean; streak_days: number; daily_credit: number; today_credit: number; total_credits: number }> {
  const base = baseForDomain(acct.domain || "");
  const data = await postJson(`${base}/v2/billing/meter/checkin-activity-status`, billingHeaders(acct), {});
  return {
    active: data.active === true,
    today_checked_in: data.today_checked_in === true,
    streak_days: Math.floor(num(data.streak_days)),
    daily_credit: num(data.daily_credit),
    today_credit: num(data.today_credit),
    total_credits: num(data.total_credits),
  };
}
async function claimDailyCheckin(acct: Account): Promise<{ credit: number; streak_days: number }> {
  const base = baseForDomain(acct.domain || "");
  const data = await postJson(`${base}/v2/billing/meter/daily-checkin`, billingHeaders(acct), {});
  return { credit: num(data.credit), streak_days: Math.floor(num(data.streak_days)) };
}
async function fetchBenefits(acct: Account): Promise<Array<{ kind: string; active: boolean; claimed: boolean; credit_num: number }>> {
  const base = baseForDomain(acct.domain || "");
  const paths: Record<string, string> = {
    compensation: "/billing/meter/compensation-status",
    gift: "/billing/meter/check-gift-claimed",
  };
  const out: Array<{ kind: string; active: boolean; claimed: boolean; credit_num: number }> = [];
  for (const [kind, path] of Object.entries(paths)) {
    try {
      const data = await postJson(`${base}${path}`, billingHeaders(acct), {});
      out.push({ kind, active: data.active === true, claimed: data.claimed === true, credit_num: num(data.credit_num) });
    } catch {
      // One benefit endpoint failing must not fail the whole run.
    }
  }
  return out;
}
async function claimBenefit(acct: Account, kind: string): Promise<void> {
  const base = baseForDomain(acct.domain || "");
  const paths: Record<string, string> = {
    compensation: "/billing/meter/claim-compensation",
    gift: "/billing/meter/claim-gift",
  };
  await postJson(`${base}${paths[kind]}`, billingHeaders(acct), {});
}
async function fetchCreditsRemain(acct: Account): Promise<number | null> {
  const base = baseForDomain(acct.domain || "");
  try {
    const data = await postJson(`${base}/v2/billing/meter/get-user-resource`, billingHeaders(acct), { PageNumber: 1, PageSize: 100, ProductCode: "p_tcaca" });
    const response = (data.Response && typeof data.Response === "object" ? data.Response : {}) as Record<string, unknown>;
    const payload = (response.Data && typeof response.Data === "object" ? response.Data : {}) as Record<string, unknown>;
    const accounts = Array.isArray(payload.Accounts) ? payload.Accounts : [];
    if (!accounts.length) return null;
    return accounts.reduce((sum: number, a: unknown) => sum + num((a as Record<string, unknown>).CapacityRemain), 0);
  } catch {
    return null;
  }
}
async function runAccount(acct: Account, mode: string): Promise<{ status: string; message: string; summary: Record<string, unknown>; tokens: Account | null }> {
  let work: Account;
  try {
    work = await ensureFresh(acct);
  } catch (e) {
    return { status: "auth_failed", message: e instanceof Error ? e.message : String(e), summary: {}, tokens: null };
  }
  const rotated = work.access_token !== acct.access_token || work.refresh_token !== acct.refresh_token;
  if (!work.email || !work.nickname || (!work.uid && !work.uin)) {
    const profile = await fetchProfile(baseForDomain(work.domain || ""), work.access_token, work.domain || "");
    const ident = extractIdentity(profile, decodeJwtPayload(work.access_token));
    for (const f of ["uid", "uin", "nickname", "email", "enterprise_id"] as const) {
      if (ident[f] && !work[f]) work[f] = ident[f];
    }
  }
  const tokens: Account | null = rotated || Boolean(work.uid || work.email) ? { ...work } : null;
  if (mode === "refresh") {
    return { status: "ok", message: "Refresh token renewed successfully", summary: {}, tokens };
  }
  try {
    let status = await fetchCheckinStatus(work);
    let claimedToday = 0;
    const benefitNotes: string[] = [];
    if (mode === "full" || mode === "sign_retry") {
      if (status.active && !status.today_checked_in) {
        const claim = await claimDailyCheckin(work);
        claimedToday = claim.credit;
        status = await fetchCheckinStatus(work);
      }
      for (const benefit of await fetchBenefits(work)) {
        if (benefit.active && !benefit.claimed) {
          try {
            await claimBenefit(work, benefit.kind);
            benefitNotes.push(`${benefit.kind === "gift" ? "Newcomer gift" : "Compensation"} +${benefit.credit_num}`);
          } catch {
            // Claiming one benefit must not fail the run.
          }
        }
      }
    }
    const remain = (await fetchCreditsRemain(work)) ?? status.total_credits;
    const summary: Record<string, unknown> = {
      credits_text: `${remain} credits`,
      credits_num: remain,
      credits_expiry: "",
      usage_text: "",
      level: "",
      checkin_streak: status.streak_days,
      active_streak: status.streak_days,
      energy: "",
      unfinished: [],
      all_done: true,
    };
    let msg: string;
    if (mode === "query") msg = `Global status checked; streak ${status.streak_days} days, balance ${remain} credits`;
    else if (!status.active) msg = "No check-in activity is currently active";
    else if (claimedToday > 0) msg = `Checked in today +${claimedToday} credits; streak ${status.streak_days} days`;
    else msg = `Already checked in today; streak ${status.streak_days} days`;
    if (benefitNotes.length) msg += "; benefits claimed: " + benefitNotes.join(", ");
    return { status: "ok", message: msg, summary, tokens };
  } catch (e) {
    if (e instanceof IntlAuthError) {
      return { status: "auth_failed", message: `Credential expired; sign in globally again (${e.message})`, summary: {}, tokens };
    }
    return { status: "error", message: e instanceof Error ? e.message : String(e), summary: {}, tokens };
  }
}

// ---------- full run (manual + cron) ----------
async function runCheckinJob(env: Env, mode: string, trigger: string): Promise<RunRecord> {
  const lockRaw = await kvGet(env, "run_lock");
  if (lockRaw) {
    try {
      const lock = JSON.parse(lockRaw) as { expires_at?: number };
      if (lock.expires_at && lock.expires_at > Date.now()) {
        throw new Error("A check-in run is already in progress");
      }
    } catch (e) {
      if (e instanceof Error && e.message.includes("already in progress")) throw e;
    }
  }
  await kvPut(env, "run_lock", JSON.stringify({ expires_at: Date.now() + 45 * 60 * 1000 }), 45 * 60);
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const run: RunRecord = {
    id: crypto.randomUUID().slice(0, 8),
    started_at: startedAt,
    status: "running",
    trigger_type: trigger,
    mode,
    target_masked: "All enabled accounts",
    total_accounts: 0,
    ok_accounts: 0,
    fail_accounts: 0,
    summary: "",
    logs: [],
  };
  try {
    const accounts = await getAccounts(env);
    const enabled = accounts.filter((a) => a.enabled);
    run.total_accounts = enabled.length;
    let ok = 0;
    let fail = 0;
    for (const acc of enabled) {
      const label = acc.email || acc.nickname || acc.label || acc.uid || acc.id;
      try {
        const result = await runAccount(acc, mode);
        if (result.tokens) {
          const idx = accounts.findIndex((a) => a.id === acc.id);
          if (idx >= 0) accounts[idx] = { ...accounts[idx], ...result.tokens, updated_at: new Date().toISOString() };
        }
        const idx = accounts.findIndex((a) => a.id === acc.id);
        if (idx >= 0) {
          accounts[idx].last_status = result.status;
          accounts[idx].last_message = result.message;
          accounts[idx].last_run_at = new Date().toISOString();
          if (result.summary && Object.keys(result.summary).length) {
            accounts[idx].last_summary = { ...(accounts[idx].last_summary || {}), ...result.summary };
          }
          if (typeof result.summary.credits_num === "number") accounts[idx].last_credits = result.summary.credits_num as number;
        }
        run.logs.push(sanitizeLog(`[${label}] ${result.status}: ${result.message}`));
        if (result.status === "ok") ok++;
        else fail++;
      } catch (e) {
        fail++;
        run.logs.push(sanitizeLog(`[${label}] error: ${e instanceof Error ? e.message : String(e)}`));
      }
    }
    await saveAccounts(env, accounts);
    run.ok_accounts = ok;
    run.fail_accounts = fail;
    run.status = enabled.length === 0 ? "failed" : fail === enabled.length ? "failed" : fail > 0 ? "partial" : "success";
    run.summary = enabled.length === 0 ? "No enabled accounts" : `${ok}/${enabled.length} accounts succeeded`;
    if (enabled.length === 0) run.logs.push("No enabled accounts to check in.");
  } catch (e) {
    run.status = "failed";
    run.summary = e instanceof Error ? e.message : String(e);
    run.logs.push(sanitizeLog(`Run failed: ${run.summary}`));
  } finally {
    run.finished_at = new Date().toISOString();
    run.duration_sec = Math.round((Date.now() - startedMs) / 1000);
    const runs = await getRuns(env);
    runs.unshift(run);
    await saveRuns(env, runs);
    await kvDelete(env, "run_lock");
  }
  return run;
}

// ---------- public views (never include tokens) ----------
function healthOf(acc: Account): { health: string; health_label: string } {
  const now = Date.now();
  if (!acc.enabled) return { health: "paused", health_label: "Paused" };
  if (acc.last_status === "auth_failed") return { health: "expired", health_label: "Credential expired" };
  const rtExp = Number(acc.refresh_expires_at_ms || 0);
  if (rtExp && rtExp <= now) return { health: "expired", health_label: "Credential expired" };
  if (rtExp && (rtExp - now) / 86400000 <= 7) return { health: "expiring", health_label: "Expiring soon" };
  const atExp = Number(acc.expires_at_ms || 0);
  if (atExp && (atExp - now) / 86400000 <= 5) return { health: "expiring", health_label: "Renewal due" };
  return { health: "healthy", health_label: "Healthy" };
}
function metaOf(expMs: number): { present: boolean; exp_str: string; days_left: number | null; expired: boolean; iss: string } {
  if (!expMs || expMs <= 0) return { present: false, exp_str: "", days_left: null, expired: false, iss: "" };
  const daysLeft = Math.round((expMs - Date.now()) / 86400000 * 10) / 10;
  return { present: true, exp_str: formatShanghai(expMs), days_left: daysLeft, expired: expMs <= Date.now(), iss: "" };
}
function publicAccount(acc: Account): Record<string, unknown> {
  const h = healthOf(acc);
  const label = acc.email || acc.nickname || acc.label || acc.uid || acc.id;
  return {
    id: acc.id,
    region: "global",
    email: acc.email || "",
    masked_phone: label,
    remark: acc.label || "",
    enabled: Boolean(acc.enabled),
    source: "oauth",
    updated: acc.updated_at || "",
    added_at: acc.added_at || "",
    health: h.health,
    health_label: h.health_label,
    last_status: acc.last_status || "pending",
    last_message: acc.last_message || "",
    last_run_at: acc.last_run_at || "",
    last_summary: acc.last_summary || {},
    at_meta: metaOf(Number(acc.expires_at_ms || 0)),
    rt_meta: metaOf(Number(acc.refresh_expires_at_ms || 0)),
  };
}
function nextRunInfo(): { enabled: boolean; next_run: { id: string; name: string; time: string; mode: string; next_at: string; in_seconds: number } | null; schedules: typeof DEFAULT_SCHEDULES } {
  // Asia/Shanghai is UTC+8, no DST.
  const nowShanghaiMs = Date.now() + 8 * 3600000;
  const nowShanghai = new Date(nowShanghaiMs);
  let best: { delta: number; item: (typeof DEFAULT_SCHEDULES)[number]; target: Date } | null = null;
  for (const item of DEFAULT_SCHEDULES) {
    if (!item.enabled) continue;
    const [hh, mm] = item.time.split(":").map(Number);
    const target = new Date(nowShanghai);
    target.setUTCHours(hh, mm, 0, 0);
    if (target.getTime() <= nowShanghai.getTime()) target.setUTCDate(target.getUTCDate() + 1);
    const delta = Math.floor((target.getTime() - nowShanghai.getTime()) / 1000);
    if (!best || delta < best.delta) best = { delta, item, target };
  }
  if (!best) return { enabled: true, next_run: null, schedules: DEFAULT_SCHEDULES };
  const t = best.target;
  const pad = (n: number) => String(n).padStart(2, "0");
  const nextAt = `${t.getUTCFullYear()}-${pad(t.getUTCMonth() + 1)}-${pad(t.getUTCDate())} ${pad(t.getUTCHours())}:${pad(t.getUTCMinutes())}`;
  return {
    enabled: true,
    next_run: { id: best.item.id, name: best.item.name, time: best.item.time, mode: best.item.mode, next_at: nextAt, in_seconds: best.delta },
    schedules: DEFAULT_SCHEDULES,
  };
}

// ---------- HTTP ----------
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/api/health") {
      return jsonResponse({
        ok: true,
        service: "workbuddy-checkin-panel",
        version: "1.1.0-cloudflare-fixed",
        runtime: "cloudflare-workers-free",
        kv_configured: Boolean(env.PANEL_KV),
        auth_configured: Boolean(await getAdminHash(env)),
        encryption_configured: Boolean((env.TOKEN_ENCRYPTION_KEY || "").trim()),
        warning: env.PANEL_KV ? undefined : "PANEL_KV is not bound: accounts and sessions are in-memory only and are lost on restart",
      });
    }

    if (path === "/api/auth/status") {
      const authed = await verifySession(env, request);
      return jsonResponse({ ok: true, authenticated: authed, initialized: Boolean(await getAdminHash(env)), password_set: Boolean(await getAdminHash(env)) });
    }

    if (path === "/api/auth/login" && request.method === "POST") {
      const ip = clientIp(request);
      const failRaw = await kvGet(env, `login_fail:${ip}`);
      let failCount = 0;
      let failFirst = 0;
      if (failRaw) {
        try {
          const f = JSON.parse(failRaw) as { count?: number; first_at?: number };
          failCount = Number(f.count || 0);
          failFirst = Number(f.first_at || 0);
          if (failCount >= MAX_LOGIN_FAILURES && Date.now() - failFirst < LOGIN_WINDOW_MS) {
            return jsonResponse({ ok: false, message: "Too many wrong passwords; try again in 5 minutes" }, 429);
          }
          if (Date.now() - failFirst >= LOGIN_WINDOW_MS) { failCount = 0; failFirst = 0; }
        } catch { failCount = 0; }
      }
      const body = (await request.json().catch(() => ({}))) as { password?: string };
      const ok = await verifyPassword(env, String(body.password || ""));
      if (!ok) {
        const next = failCount + 1;
        await kvPut(env, `login_fail:${ip}`, JSON.stringify({ count: next, first_at: failFirst || Date.now() }), 300);
        return jsonResponse({ ok: false, message: next >= MAX_LOGIN_FAILURES ? "Wrong password; this address is locked for 5 minutes" : `Wrong password (${MAX_LOGIN_FAILURES - next} tries left)` }, 401);
      }
      await kvDelete(env, `login_fail:${ip}`);
      const token = await createSession(env);
      return jsonResponse({ ok: true, message: "Signed in" }, 200, { "Set-Cookie": sessionCookieHeader(token, SESSION_TTL_SEC) });
    }

    // Everything below requires a session. Login / status / health are above.
    if (path.startsWith("/api/")) {
      if (!(await verifySession(env, request))) {
        return jsonResponse({ ok: false, message: "Not signed in or session expired; sign in again" }, 401);
      }
      if (request.method !== "GET" && !requireCsrf(request)) {
        return jsonResponse({ ok: false, message: "Missing security header; request blocked" }, 403);
      }
    }

    if (path === "/api/auth/logout" && request.method === "POST") {
      await deleteSession(env, request);
      return jsonResponse({ ok: true, message: "Signed out safely" }, 200, { "Set-Cookie": sessionCookieHeader("", 0) });
    }
    if (path === "/api/auth/logout-all" && request.method === "POST") {
      await deleteAllSessions(env);
      return jsonResponse({ ok: true, message: "All online sessions signed out" }, 200, { "Set-Cookie": sessionCookieHeader("", 0) });
    }
    if (path === "/api/auth/password" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as { old_password?: string; new_password?: string };
      const oldOk = await verifyPassword(env, String(body.old_password || ""));
      if (!oldOk) return jsonResponse({ ok: false, message: "Current password is incorrect" }, 400);
      const next = String(body.new_password || "");
      if (next.length < 8 || next.length > 128 || !next.trim()) {
        return jsonResponse({ ok: false, message: "New password must be 8-128 characters and not all spaces" }, 400);
      }
      await setAdminPassword(env, next);
      await deleteAllSessions(env);
      return jsonResponse({ ok: true, message: "Password changed; sign in with the new password" }, 200, { "Set-Cookie": sessionCookieHeader("", 0) });
    }

    if (path === "/api/overview" && request.method === "GET") {
      const accounts = await getAccounts(env);
      const pub = accounts.map(publicAccount);
      const runs = await getRuns(env);
      const healthy = pub.filter((a) => a.health === "healthy").length;
      const expiring = pub.filter((a) => a.health === "expiring").length;
      const expired = pub.filter((a) => a.health === "expired").length;
      const paused = pub.filter((a) => a.health === "paused").length;
      const sched = nextRunInfo();
      // Last 7 days trend, Shanghai dates.
      const trendMap = new Map<string, { date: string; label: string; success: number; partial: number; failed: number; cancelled: number; total: number }>();
      for (let offset = -6; offset <= 0; offset++) {
        const d = new Date(Date.now() + 8 * 3600000 + offset * 86400000);
        const key = d.toISOString().slice(0, 10);
        trendMap.set(key, { date: key, label: key.slice(5), success: 0, partial: 0, failed: 0, cancelled: 0, total: 0 });
      }
      for (const r of runs) {
        const day = String(r.started_at || "").slice(0, 10);
        const row = trendMap.get(day);
        if (!row) continue;
        if (r.status === "success") row.success++;
        else if (r.status === "partial") row.partial++;
        else if (r.status === "failed") row.failed++;
        else if (r.status === "cancelled") row.cancelled++;
        else continue;
        row.total++;
      }
      return jsonResponse({
        ok: true,
        version: "1.1.0-cloudflare-fixed",
        stats: {
          total_accounts: pub.length,
          enabled_accounts: pub.filter((a) => a.enabled).length,
          healthy_accounts: healthy,
          expiring_accounts: expiring,
          expired_accounts: expired,
          paused_accounts: paused,
        },
        accounts: pub,
        active_run: null,
        scheduler: sched,
        recent_runs: runs.slice(0, 15),
        daily_trend: [...trendMap.values()],
        engine: { exists: true, script_version: "cloudflare-1.1.0", upstream_repo: "L0NE-6/WorkBuddy-Daily", release_tag: "", commit_sha: "", synced_at: "" },
        notify_configured: [],
      });
    }

    if (path === "/api/accounts" && request.method === "GET") {
      const accounts = await getAccounts(env);
      return jsonResponse({ ok: true, accounts: accounts.map(publicAccount) });
    }

    if (path === "/api/accounts/export.json" && request.method === "GET") {
      // Magpie format only, and only for global accounts. Never the raw vault.
      const accounts = await getAccounts(env);
      const out = [];
      for (const ent of accounts) {
        if (!ent.uid || !ent.access_token) continue;
        const entry: Record<string, unknown> = {
          uid: ent.uid,
          nickname: ent.email || ent.nickname || ent.uid,
          enterpriseId: ent.enterprise_id || "",
          accessToken: ent.access_token,
          refreshToken: ent.refresh_token || "",
          expiresAt: Number(ent.expires_at_ms || 0),
          domain: ent.domain || "www.workbuddy.ai",
        };
        if (Number(ent.refresh_expires_at_ms || 0) > 0) entry.refreshExpiresAt = Number(ent.refresh_expires_at_ms);
        if (ent.email) entry.email = ent.email;
        out.push(entry);
      }
      return jsonResponse(
        { format: "workbuddy-accounts", version: 1, accounts: out },
        200,
        { "Content-Disposition": 'attachment; filename="workbuddy-accounts.json"' },
      );
    }

    if (path === "/api/accounts/intl/start" && request.method === "POST") {
      let data: Record<string, unknown>;
      try {
        const resp = await fetch(`${GLOBAL_BASE}${API_PREFIX}/auth/state?platform=workbuddy`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json", "User-Agent": CLIENT_UA },
          body: "{}",
          signal: AbortSignal.timeout(30000),
        });
        data = await parseEnvelope(resp);
      } catch (e) {
        return jsonResponse({ ok: false, message: e instanceof Error ? e.message : String(e) }, 502);
      }
      const state = String(data.state ?? data.State ?? "");
      if (!state) return jsonResponse({ ok: false, message: "WorkBuddy did not issue a login state; try again later" }, 502);
      const authUrl = String(data.authUrl ?? data.auth_url ?? data.url ?? "") || `${GLOBAL_BASE}/login?state=${state}`;
      // Store state server-side in KV; the login_id is only a random id, not the state.
      const loginId = `wbo_${crypto.randomUUID().replace(/-/g, "")}`;
      await kvPut(env, `oauth:${loginId}`, JSON.stringify({ state, expires_at: Date.now() + OAUTH_TTL_SEC * 1000 }), OAUTH_TTL_SEC);
      return jsonResponse({ ok: true, login_id: loginId, auth_url: authUrl, expires_in: OAUTH_TTL_SEC });
    }

    if (path === "/api/accounts/intl/poll" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as { login_id?: string; label?: string };
      const loginId = String(body.login_id ?? "");
      const stored = loginId ? await kvGet(env, `oauth:${loginId}`) : null;
      if (!stored) return jsonResponse({ ok: true, done: true, error: "Login session not found; start login again" });
      let sess: { state?: string; expires_at?: number };
      try {
        sess = JSON.parse(stored) as { state?: string; expires_at?: number };
      } catch {
        return jsonResponse({ ok: true, done: true, error: "Login session not found; start login again" });
      }
      if (!sess.state || (sess.expires_at && sess.expires_at <= Date.now())) {
        await kvDelete(env, `oauth:${loginId}`);
        return jsonResponse({ ok: true, done: true, error: "Login timed out; start login again" });
      }
      let data: Record<string, unknown>;
      try {
        data = await getJson(`${GLOBAL_BASE}${API_PREFIX}/auth/token?state=${encodeURIComponent(sess.state)}`, { Accept: "application/json", "User-Agent": CLIENT_UA });
      } catch {
        return jsonResponse({ ok: true, done: false });
      }
      const accessToken = String(data.accessToken ?? data.access_token ?? "");
      if (!accessToken) return jsonResponse({ ok: true, done: false });
      const domain = String(data.domain || "");
      const profile = await fetchProfile(GLOBAL_BASE, accessToken, domain);
      const identity = extractIdentity(profile, data, decodeJwtPayload(accessToken));
      const nowMs = Date.now();
      const expiresIn = num(data.expiresIn ?? data.expires_in);
      const refreshExpiresIn = num(data.refreshExpiresIn ?? data.refresh_expires_in);
      const uid = identity.uid || String(decodeJwtPayload(accessToken).sub || decodeJwtPayload(accessToken).preferred_username || crypto.randomUUID().slice(0, 8));
      const label = String(body.label || "").trim() || identity.email || uid;
      const accounts = await getAccounts(env);
      const existingIdx = accounts.findIndex((a) => a.uid === uid || a.id === uid);
      const account: Account = {
        id: existingIdx >= 0 ? accounts[existingIdx].id : crypto.randomUUID().slice(0, 8),
        label,
        uid,
        email: identity.email,
        nickname: identity.nickname,
        domain: domain || identity.domain || "www.workbuddy.ai",
        access_token: accessToken,
        refresh_token: String(data.refreshToken ?? ""),
        expires_at_ms: expiresIn > 0 ? nowMs + Math.floor(expiresIn * 1000) : 0,
        refresh_expires_at_ms: refreshExpiresIn > 0 ? nowMs + Math.floor(refreshExpiresIn * 1000) : 0,
        enabled: true,
        updated_at: new Date().toISOString(),
        added_at: existingIdx >= 0 ? accounts[existingIdx].added_at : new Date().toISOString(),
      };
      if (existingIdx >= 0) accounts[existingIdx] = { ...accounts[existingIdx], ...account };
      else accounts.push(account);
      await saveAccounts(env, accounts);
      await kvDelete(env, `oauth:${loginId}`);
      return jsonResponse({ ok: true, done: true, message: "Global account signed in and saved", account: publicAccount(account) });
    }

    if (path === "/api/accounts/import" && request.method === "POST") {
      // Accepts three shapes (all require a signed-in admin):
      //  1. body.accounts: a JSON array of account objects
      //     (e.g. the file exported by /api/accounts/export.json)
      //  2. raw_text / lines holding JSON: {format, accounts:[...]},
      //     a plain array [...], or a single account object {...}
      //  3. Text lines (unchanged): phone:access:refresh or access:refresh
      const body = (await request.json().catch(() => ({}))) as {
        lines?: string; raw_text?: string; accounts?: unknown;
      };
      const text = String(body.lines ?? body.raw_text ?? "");
      if (text.length > 1_000_000) {
        return jsonResponse({ ok: false, message: "Import file is too large (max 1 MB)" }, 400);
      }
      const accounts = await getAccounts(env);
      let added = 0;
      let updated = 0;
      const errors: string[] = [];
      const nowIso = () => new Date().toISOString();

      const validToken = (t: unknown): t is string =>
        typeof t === "string" && t.length >= 20 && !/[\s\x00-\x1f]/.test(t);

      // expiresAt may be ms (as exported), seconds (JWT exp), or an ISO date.
      const toMs = (v: unknown): number | undefined => {
        if (typeof v === "number" && Number.isFinite(v) && v > 0) {
          return v > 1e12 ? Math.floor(v) : v > 1e9 ? Math.floor(v * 1000) : undefined;
        }
        if (typeof v === "string" && v.trim()) {
          const n = Date.parse(v);
          return Number.isFinite(n) ? n : undefined;
        }
        return undefined;
      };

      // Shared upsert: new accounts are added; an existing account
      // (same uid) keeps its id, added_at, enabled state and last run
      // state and only gets fresh tokens + expiry.
      const upsert = (fields: {
        uid: string; label: string; phone?: string; email?: string;
        nickname?: string; domain?: string; enterprise_id?: string;
        access_token: string; refresh_token?: string;
        expires_at_ms?: number; refresh_expires_at_ms?: number;
      }) => {
        const existingIdx = accounts.findIndex((a) => a.uid === fields.uid || a.id === fields.uid);
        const account: Account = {
          id: existingIdx >= 0 ? accounts[existingIdx].id : crypto.randomUUID().slice(0, 8),
          label: fields.label,
          phone: fields.phone,
          uid: fields.uid,
          email: fields.email || "",
          nickname: fields.nickname,
          domain: fields.domain || "www.workbuddy.ai",
          enterprise_id: fields.enterprise_id,
          access_token: fields.access_token,
          refresh_token: fields.refresh_token || "",
          expires_at_ms: fields.expires_at_ms,
          refresh_expires_at_ms: fields.refresh_expires_at_ms,
          enabled: existingIdx >= 0 ? accounts[existingIdx].enabled : true,
          updated_at: nowIso(),
          added_at: existingIdx >= 0 ? accounts[existingIdx].added_at : nowIso(),
        };
        for (const k of Object.keys(account) as (keyof Account)[]) {
          if (account[k] === undefined) delete account[k];
        }
        if (existingIdx >= 0) {
          accounts[existingIdx] = { ...accounts[existingIdx], ...account };
          updated++;
        } else {
          accounts.push(account);
          added++;
        }
      };

      // One JSON entry: the Magpie export format produced by
      // /api/accounts/export.json, plus snake_case aliases.
      const applyJsonEntry = (entry: unknown, index: number) => {
        const label = `account #${index + 1}`;
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
          errors.push(`${label}: not an object`);
          return;
        }
        const e = entry as Record<string, unknown>;
        if (String(JSON.stringify(e)).includes("$wbEncrypted")) {
          errors.push(`${label}: encrypted envelope entries are not accepted; use Google login`);
          return;
        }
        const at = e.accessToken ?? e.access_token;
        const rt = e.refreshToken ?? e.refresh_token;
        if (!validToken(at)) { errors.push(`${label}: missing or invalid accessToken`); return; }
        if (rt !== undefined && rt !== "" && !validToken(rt)) {
          errors.push(`${label}: invalid refreshToken`); return;
        }
        const payload = decodeJwtPayload(String(at));
        const uid = String(e.uid ?? e.id ?? payload.preferred_username ?? payload.sub ?? "");
        if (!uid) { errors.push(`${label}: no uid and access token has no subject`); return; }
        const email = String(e.email ?? e.nickname ?? payload.preferred_username ?? "");
        const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
        upsert({
          uid,
          label: isEmail ? email : (String(e.nickname ?? "") || uid),
          phone: typeof e.phone === "string" ? e.phone : undefined,
          email: isEmail ? email : "",
          nickname: typeof e.nickname === "string" ? e.nickname : undefined,
          domain: typeof e.domain === "string" ? e.domain : "www.workbuddy.ai",
          enterprise_id: typeof e.enterpriseId === "string"
            ? e.enterpriseId
            : (typeof e.enterprise_id === "string" ? e.enterprise_id : undefined),
          access_token: String(at),
          refresh_token: typeof rt === "string" ? rt : "",
          expires_at_ms: toMs(e.expiresAt ?? e.expires_at_ms ?? e.expires_at ?? payload.exp),
          refresh_expires_at_ms: toMs(e.refreshExpiresAt ?? e.refresh_expires_at_ms),
        });
      };

      if (Array.isArray(body.accounts)) {
        body.accounts.forEach((entry, i) => applyJsonEntry(entry, i));
      } else {
        const trimmed = text.trim();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
          let parsed: unknown;
          try {
            parsed = JSON.parse(trimmed);
          } catch {
            return jsonResponse({ ok: false, message: "Invalid JSON: could not parse the file" }, 400);
          }
          const list = Array.isArray(parsed)
            ? parsed
            : (parsed && typeof parsed === "object" && Array.isArray((parsed as Record<string, unknown>).accounts)
              ? (parsed as Record<string, unknown>).accounts as unknown[]
              : [parsed]);
          list.forEach((entry, i) => applyJsonEntry(entry, i));
        } else {
          const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
          for (const line of lines) {
            if (line.includes("$wbEncrypted") || line.includes('"envelope"')) {
              errors.push("Encrypted envelope lines are not accepted; use Google login");
              continue;
            }
            const parts = line.split(":");
            if (parts.length < 2) { errors.push("Invalid line: expected phone:access:refresh"); continue; }
            const [phone, at, rt] = parts;
            if (!validToken(at)) { errors.push(`Invalid access token for ${phone}`); continue; }
            if (rt && !validToken(rt)) { errors.push(`Invalid refresh token for ${phone}`); continue; }
            const payload = decodeJwtPayload(at);
            const uid = String(payload.preferred_username || payload.sub || phone);
            upsert({
              uid,
              label: phone,
              phone,
              email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(phone) ? phone : "",
              domain: "www.workbuddy.ai",
              access_token: at,
              refresh_token: rt || "",
              expires_at_ms: toMs(payload.exp),
            });
          }
        }
      }
      await saveAccounts(env, accounts);
      const message = `Imported ${added} new, updated ${updated}` +
        (errors.length ? `, ${errors.length} failed` : "");
      return jsonResponse({ ok: true, added, updated, errors, message });
    }

    if (path.startsWith("/api/accounts/") && request.method === "DELETE") {
      const id = decodeURIComponent(path.slice("/api/accounts/".length));
      if (!id || id.includes("/")) return jsonResponse({ ok: false, message: "Invalid account ID" }, 400);
      const accounts = await getAccounts(env);
      const filtered = accounts.filter((a) => a.id !== id);
      if (filtered.length === accounts.length) return jsonResponse({ ok: false, message: "Account does not exist" }, 404);
      await saveAccounts(env, filtered);
      return jsonResponse({ ok: true, message: "Account deleted" });
    }

    if (path.startsWith("/api/accounts/") && request.method === "PATCH") {
      const id = decodeURIComponent(path.slice("/api/accounts/".length));
      if (!id || id.includes("/")) return jsonResponse({ ok: false, message: "Invalid account ID" }, 400);
      const body = (await request.json().catch(() => ({}))) as Partial<Account>;
      const accounts = await getAccounts(env);
      const target = accounts.find((a) => a.id === id);
      if (!target) return jsonResponse({ ok: false, message: "Not found" }, 404);
      if (typeof body.enabled === "boolean") target.enabled = body.enabled;
      if (typeof body.label === "string" && body.label.trim()) target.label = body.label.trim().slice(0, 80);
      target.updated_at = new Date().toISOString();
      await saveAccounts(env, accounts);
      return jsonResponse({ ok: true, account: publicAccount(target) });
    }

    if (path.startsWith("/api/accounts/") && path.endsWith("/refresh") && request.method === "POST") {
      const id = decodeURIComponent(path.slice("/api/accounts/".length, -"/refresh".length));
      const accounts = await getAccounts(env);
      const target = accounts.find((a) => a.id === id);
      if (!target) return jsonResponse({ ok: false, message: "Account does not exist" }, 404);
      try {
        const refreshed = await refreshAccount(target);
        const idx = accounts.findIndex((a) => a.id === id);
        accounts[idx] = { ...accounts[idx], ...refreshed, updated_at: new Date().toISOString() };
        await saveAccounts(env, accounts);
        return jsonResponse({ ok: true, message: "Account token refreshed and saved", account: publicAccount(accounts[idx]) });
      } catch (e) {
        return jsonResponse({ ok: false, message: e instanceof Error ? e.message : String(e) }, 400);
      }
    }

    if (path === "/api/runs" && request.method === "GET") {
      const runs = await getRuns(env);
      return jsonResponse({ ok: true, active_run: null, runs });
    }

    if (path.startsWith("/api/runs/") && request.method === "GET") {
      const tail = path.slice("/api/runs/".length).split("/")[0];
      const runs = await getRuns(env);
      const found = runs.find((r) => r.id === tail);
      if (!found) return jsonResponse({ ok: false, message: "Run record not found" }, 404);
      return jsonResponse({ ok: true, run: found });
    }

    if (path === "/api/runs/start" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as { mode?: string };
      const mode = ["full", "query", "refresh", "sign_retry"].includes(String(body.mode || "")) ? String(body.mode) : "full";
      try {
        const run = await runCheckinJob(env, mode, "manual");
        return jsonResponse({ ok: true, run_id: run.id, run });
      } catch (e) {
        return jsonResponse({ ok: false, message: e instanceof Error ? e.message : String(e) }, 409);
      }
    }

    if (path === "/api/config" && request.method === "GET") {
      const sched = nextRunInfo();
      return jsonResponse({
        ok: true,
        config: {
          scheduler: { enabled: true, schedules: sched.schedules },
          task_options: { tasks: "", skip_tasks: "", mp_gap: 45, action_gap: 1.5, makeup_max_per_run: 0, no_desktop: false, activity_chat_fallback: true, activity_force_chat: false, run_timeout_minutes: 45, keep_runs: 30 },
          notify: { policy: "fail", configured_channels: [], fields: {} },
        },
      });
    }

    if (path === "/api/diagnostics" && request.method === "GET") {
      const accounts = await getAccounts(env);
      const runs = await getRuns(env);
      return jsonResponse({
        ok: true,
        generated_at: new Date().toISOString(),
        service: { name: "workbuddy-checkin-panel", version: "1.1.0-cloudflare-fixed", runtime: "cloudflare-workers-free" },
        storage: { kv_configured: Boolean(env.PANEL_KV), encryption_configured: Boolean((env.TOKEN_ENCRYPTION_KEY || "").trim()) },
        accounts: { total: accounts.length, enabled: accounts.filter((a) => a.enabled).length },
        runs_7d: { total: runs.length },
        active_run: null,
      });
    }

    if (path.startsWith("/api/")) {
      return jsonResponse({ ok: false, message: "API endpoint not found" }, 404);
    }

    return env.ASSETS.fetch(request);
  },

  async scheduled(_event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      runCheckinJob(env, "full", "schedule").catch((e) => {
        // Cron must never throw; the failure is recorded in the next run record when possible.
        console.error("scheduled check-in failed", e instanceof Error ? e.message : String(e));
      }),
    );
  },
};
