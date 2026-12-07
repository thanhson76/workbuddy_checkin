export interface Env {
  ASSETS: Fetcher;
  PANEL_KV?: KVNamespace;
  WB_INIT_PASSWORD?: string;
}

interface Account {
  id: string;
  label: string;
  phone?: string;
  access_token: string;
  refresh_token: string;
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

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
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
      const resp = await fetch(
        "https://workbuddy.tencent.com/billing/meter/checkin-activity-status",
        {
          method: "GET",
          headers: {
            Authorization: `Bearer ${acc.access_token}`,
            "User-Agent": "WorkBuddy-CF-Worker/1.0",
          },
        }
      );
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
      return jsonResponse({
        accounts_total: accounts.length,
        accounts_enabled: accounts.filter((a) => a.enabled).length,
        last_run: runs[0] ?? null,
        runtime: "cloudflare-workers-free",
      });
    }

    if (path === "/api/accounts" && request.method === "GET") {
      return jsonResponse({ accounts: await getAccounts(env) });
    }

    if (path === "/api/accounts/import" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as {
        lines?: string;
      };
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

    if (path === "/api/runs" && request.method === "GET") {
      return jsonResponse({ runs: await getRuns(env) });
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
