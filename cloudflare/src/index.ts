export interface Env {
  ASSETS: Fetcher;
  PANEL_KV?: KVNamespace;
  WB_INIT_PASSWORD?: string;
}

interface Account {
  id: string;
  label: string;
  phone?: string;
  email?: string;
  uid?: string;
  domain?: string;
  access_token: string;
  refresh_token: string;
  expires_at_ms?: number;
  refresh_expires_at_ms?: number;
  enabled: boolean;
  last_status?: string;
  last_credits?: number;
  updated_at?: string;
}

interface RunRecord {
  id: string;
  started_at: string;
  finished_at?: string;
  status: "running" | "success" | "failed";
  summary: string;
  logs: string[];
}

const GLOBAL_BASE = "https://www.workbuddy.ai";
const API_PREFIX = "/v2/plugin";
const CLIENT_UA = "CLI/2.63.2 CodeBuddy/2.63.2";
const OAUTH_TTL_SEC = 600;

const memStore = new Map<string, string>();

async function kvGet(env: Env, key: string): Promise<string | null> {
  if (env.PANEL_KV) return env.PANEL_KV.get(key);
  return memStore.get(key) ?? null;
}

async function kvPut(env: Env, key: string, val: string): Promise<void> {
  if (env.PANEL_KV) {
    await env.PANEL_KV.put(key, val);
  } else {
    memStore.set(key, val);
  }
}

async function kvDelete(env: Env, key: string): Promise<void> {
  if (env.PANEL_KV) {
    await env.PANEL_KV.delete(key);
  } else {
    memStore.delete(key);
  }
}

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

async function getAccounts(env: Env): Promise<Account[]> {
  const raw = await kvGet(env, "accounts");
  if (!raw) return [];
  try {
    return JSON.parse(raw) as Account[];
  } catch {
    return [];
  }
}

async function saveAccounts(env: Env, accounts: Account[]): Promise<void> {
  await kvPut(env, "accounts", JSON.stringify(accounts));
}

async function getRuns(env: Env): Promise<RunRecord[]> {
  const raw = await kvGet(env, "runs");
  if (!raw) return [];
  try {
    return JSON.parse(raw) as RunRecord[];
  } catch {
    return [];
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

async function runCheckinJob(env: Env): Promise<RunRecord> {
  const accounts = await getAccounts(env);
  const enabled = accounts.filter((a) => a.enabled);
  const run: RunRecord = {
    id: crypto.randomUUID().slice(0, 8),
    started_at: new Date().toISOString(),
    status: "success",
    summary: `Checked ${enabled.length} account(s)`,
    logs: [],
  };

  for (const acc of enabled) {
    try {
      const base = acc.domain?.includes("codebuddy.ai")
        ? "https://www.codebuddy.ai"
        : GLOBAL_BASE;
      const resp = await fetch(`${base}/billing/meter/checkin-activity-status`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${acc.access_token}`,
          "User-Agent": CLIENT_UA,
        },
      });
      run.logs.push(`[${acc.label}] status=${resp.status}`);
      acc.last_status = resp.ok ? "ok" : `http_${resp.status}`;
      acc.updated_at = new Date().toISOString();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      run.logs.push(`[${acc.label}] error=${msg}`);
      acc.last_status = "error";
    }
  }

  run.finished_at = new Date().toISOString();
  await saveAccounts(env, accounts);

  const runs = await getRuns(env);
  runs.unshift(run);
  await kvPut(env, "runs", JSON.stringify(runs.slice(0, 30)));
  return run;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/api/health") {
      return jsonResponse({ ok: true, runtime: "cloudflare-workers-free" });
    }

    if (path === "/api/auth/status") {
      return jsonResponse({
        authenticated: true,
        password_set: Boolean(env.WB_INIT_PASSWORD),
      });
    }

    if (path === "/api/overview") {
      const accounts = await getAccounts(env);
      const runs = await getRuns(env);
      const publicAccounts = accounts.map((a) => ({
        ...a,
        masked_id: a.label,
        masked_phone: a.label,
        remark: a.label,
        note: a.label,
        health: a.enabled ? "healthy" : "disabled",
        health_label: a.enabled ? "Healthy" : "Paused",
        status: a.last_status ?? "healthy",
        at_meta: { iss: a.domain ?? "www.workbuddy.ai" },
        rt_meta: { iss: a.domain ?? "www.workbuddy.ai" },
      }));
      return jsonResponse({
        ok: true,
        accounts: publicAccounts,
        accounts_total: accounts.length,
        accounts_enabled: accounts.filter((a) => a.enabled).length,
        last_run: runs[0] ?? null,
        runtime: "cloudflare-workers-free",
      });
    }

    if (path === "/api/accounts" && request.method === "GET") {
      const accounts = await getAccounts(env);
      return jsonResponse({
        ok: true,
        accounts: accounts.map((a) => ({
          ...a,
          masked_id: a.label,
          masked_phone: a.label,
          remark: a.label,
          note: a.label,
          health: a.enabled ? "healthy" : "disabled",
          health_label: a.enabled ? "Healthy" : "Paused",
          status: a.last_status ?? "healthy",
          at_meta: { iss: a.domain ?? "www.workbuddy.ai" },
          rt_meta: { iss: a.domain ?? "www.workbuddy.ai" },
        })),
      });
    }

    if (path === "/api/accounts/export.json" && request.method === "GET") {
      const accounts = await getAccounts(env);
      return jsonResponse(
        { accounts },
        200,
        { "Content-Disposition": 'attachment; filename="workbuddy-accounts.json"' }
      );
    }

    if (path === "/api/accounts/intl/start" && request.method === "POST") {
      const resp = await fetch(
        `${GLOBAL_BASE}${API_PREFIX}/auth/state?platform=workbuddy`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            "User-Agent": CLIENT_UA,
          },
          body: "{}",
        }
      );
      const envJson = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
      const data = (envJson.data ?? envJson) as Record<string, unknown>;
      const state = String(data.state ?? data.State ?? "");
      if (!state) {
        return jsonResponse(
          { ok: false, message: "WorkBuddy did not issue a login state; try again later" },
          502
        );
      }
      const authUrl =
        String(data.authUrl ?? data.auth_url ?? data.url ?? "") ||
        `${GLOBAL_BASE}/login?state=${state}`;
      const payloadObj = { state, expires_at: Date.now() + OAUTH_TTL_SEC * 1000 };
      const loginId = `wbo_${btoa(JSON.stringify(payloadObj))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "")}`;
      return jsonResponse({
        ok: true,
        login_id: loginId,
        auth_url: authUrl,
        expires_in: OAUTH_TTL_SEC,
      });
    }

    if (path === "/api/accounts/intl/poll" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as {
        login_id?: string;
        label?: string;
      };
      const loginId = String(body.login_id ?? "");
      let sess: { state: string; expires_at: number } | null = null;
      if (loginId.startsWith("wbo_")) {
        try {
          const b64 = loginId.slice(4).replace(/-/g, "+").replace(/_/g, "/");
          const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
          sess = JSON.parse(atob(padded)) as { state: string; expires_at: number };
        } catch {
          sess = null;
        }
      }
      if (!sess || !sess.state) {
        return jsonResponse({
          ok: true,
          done: true,
          error: "Login session not found; start login again",
        });
      }
      if (sess.expires_at <= Date.now()) {
        return jsonResponse({
          ok: true,
          done: true,
          error: "Login timed out; start login again",
        });
      }
      const resp = await fetch(
        `${GLOBAL_BASE}${API_PREFIX}/auth/token?state=${encodeURIComponent(sess.state)}`,
        { headers: { Accept: "application/json", "User-Agent": CLIENT_UA } }
      );
      const envJson = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
      const data = (envJson.data ?? envJson) as Record<string, unknown>;
      const accessToken = String(data.accessToken ?? data.access_token ?? "");
      if (!accessToken) {
        return jsonResponse({ ok: true, done: false });
      }

      const payload = decodeJwtPayload(accessToken);
      const uid = String(payload.sub ?? payload.preferred_username ?? crypto.randomUUID().slice(0, 8));
      const label = String(body.label ?? "").trim() || String(payload.email ?? uid);
      const nowMs = Date.now();
      const expiresIn = Number(data.expiresIn ?? data.expires_in ?? 0);
      const refreshExpiresIn = Number(data.refreshExpiresIn ?? data.refresh_expires_in ?? 0);

      const accounts = await getAccounts(env);
      const existingIdx = accounts.findIndex((a) => a.uid === uid || a.id === uid);
      const account: Account = {
        id: existingIdx >= 0 ? accounts[existingIdx].id : crypto.randomUUID().slice(0, 8),
        label,
        uid,
        email: String(payload.email ?? ""),
        domain: String(data.domain ?? "www.workbuddy.ai"),
        access_token: accessToken,
        refresh_token: String(data.refreshToken ?? ""),
        expires_at_ms: expiresIn > 0 ? nowMs + expiresIn * 1000 : 0,
        refresh_expires_at_ms: refreshExpiresIn > 0 ? nowMs + refreshExpiresIn * 1000 : 0,
        enabled: true,
        updated_at: new Date().toISOString(),
      };
      if (existingIdx >= 0) {
        accounts[existingIdx] = account;
      } else {
        accounts.push(account);
      }
      await saveAccounts(env, accounts);
      return jsonResponse({ ok: true, done: true, account });
    }

    if (path === "/api/accounts/import" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as { lines?: string };
      const lines = (body.lines ?? "")
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const accounts = await getAccounts(env);
      let added = 0;
      for (const line of lines) {
        const parts = line.split(":");
        if (parts.length >= 2) {
          accounts.push({
            id: crypto.randomUUID().slice(0, 8),
            label: parts[0],
            phone: parts[0],
            access_token: parts[1] ?? "",
            refresh_token: parts[2] ?? "",
            enabled: true,
          });
          added++;
        }
      }
      await saveAccounts(env, accounts);
      return jsonResponse({ ok: true, added });
    }

    if (path.startsWith("/api/accounts/") && request.method === "DELETE") {
      const id = path.slice("/api/accounts/".length);
      const accounts = await getAccounts(env);
      const filtered = accounts.filter((a) => a.id !== id);
      await saveAccounts(env, filtered);
      return jsonResponse({ ok: true });
    }

    if (path.startsWith("/api/accounts/") && request.method === "PATCH") {
      const id = path.slice("/api/accounts/".length);
      const body = (await request.json().catch(() => ({}))) as Partial<Account>;
      const accounts = await getAccounts(env);
      const target = accounts.find((a) => a.id === id);
      if (!target) return jsonResponse({ ok: false, message: "Not found" }, 404);
      if (typeof body.enabled === "boolean") target.enabled = body.enabled;
      if (typeof body.label === "string" && body.label.trim()) target.label = body.label.trim();
      await saveAccounts(env, accounts);
      return jsonResponse({ ok: true, account: target });
    }

    if (path === "/api/runs" && request.method === "GET") {
      return jsonResponse({ ok: true, runs: await getRuns(env) });
    }

    if (path === "/api/runs/start" && request.method === "POST") {
      const run = await runCheckinJob(env);
      return jsonResponse({ ok: true, run });
    }

    if (path.startsWith("/api/")) {
      return jsonResponse({ error: "Not implemented on Free Worker" }, 404);
    }

    return env.ASSETS.fetch(request);
  },

  async scheduled(
    _event: ScheduledEvent,
    env: Env,
    ctx: ExecutionContext
  ): Promise<void> {
    ctx.waitUntil(runCheckinJob(env));
  },
};
