import { Container, getContainer } from "@cloudflare/containers";

export interface Env {
  PANEL_CONTAINER: DurableObjectNamespace<WorkBuddyPanelContainer>;
  WB_INIT_PASSWORD?: string;
}

export class WorkBuddyPanelContainer extends Container<Env> {
  defaultPort = 8080;
  sleepAfter = "10m";

  envVars = {
    TZ: "Asia/Shanghai",
    WBPANEL_HOST: "0.0.0.0",
    WBPANEL_PORT: "8080",
    WBPANEL_DATA_DIR: "/data",
    WBPANEL_ENGINE_DIR: "/app/engine",
    WB_INIT_PASSWORD: this.env.WB_INIT_PASSWORD ?? "",
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const container = getContainer(env.PANEL_CONTAINER, "main");
    return container.fetch(request);
  },

  async scheduled(
    _event: ScheduledEvent,
    env: Env,
    ctx: ExecutionContext
  ): Promise<void> {
    const container = getContainer(env.PANEL_CONTAINER, "main");
    // Đánh thức container để scheduler.py bên trong tự kiểm tra và chạy lịch
    ctx.waitUntil(
      container.fetch(new Request("http://internal/api/health"))
    );
  },
};
