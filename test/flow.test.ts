import { randomBytes } from "node:crypto";
import { exportPKCS8, generateKeyPair } from "jose";
import { describe, expect, it } from "vitest";
import type { ManualDestination } from "../src/config.ts";
import { openStore } from "../src/db.ts";
import { createInstallationService } from "../src/installations.ts";
import { createPhotonApi } from "../src/photon/api.ts";
import { createAssertionSigner } from "../src/photon/assertion.ts";
import { createInstallationClient } from "../src/photon/installations.ts";
import { createAppProvisioner, createManualProvisioner } from "../src/photon/provisioner.ts";
import { createTokenSource } from "../src/photon/token.ts";
import { createSupermemoryClient } from "../src/relay/supermemory.ts";
import { createRelayWorker } from "../src/relay/worker.ts";
import { createApp } from "../src/server.ts";
import { fakeFetch, json, messageReceived, newWebhookSecret, ORG_ID, PROJECT_ID, signedHeaders } from "./fixtures.ts";

const API = "https://api.staging.photon.codes";
const TOKEN_URL = "https://auth.example/oauth2/token";
const SUPERMEMORY = "https://api.supermemory.example";
const PUBLIC = "https://relay.example";

async function harness(options: {
  mode: "manual" | "app";
  destinationsApiStatus?: number;
  /** Photon has seen this create before: it answers with the destination an earlier run made at this key. */
  replayedKey?: string;
  /** Like `replayedKey`, but the whole URL of the destination the earlier run made. */
  replayedUrl?: string;
  /** Photon honors the idempotency key: the first create is new, every later one is a replay. */
  idempotent?: boolean;
  /** The public base URL the provisioner is given. */
  publicBaseUrl?: string;
  /** Photon makes the first create but its answer never arrives (the App sees a 503). */
  loseFirstCreate?: boolean;
  /** A replay leaves `signingSecret` out instead of sending null. */
  replayOmitsSecret?: boolean;
  /** A fresh create answers with this URL instead of the one the App sent. */
  createdUrl?: string;
  /** How long the App waits for one Photon call. */
  photonTimeoutMs?: number;
}) {
  const dataKey = randomBytes(32);
  const store = openStore(":memory:");
  // `revoked`: uninstalled in Photon — the credential and any token it issued stop working.
  const state = {
    revoked: false,
    supermemoryStatus: 200,
    destinationsApiStatus: options.destinationsApiStatus,
    /** What a create made, so an idempotent replay can answer with it. */
    first: undefined as { url: string; signingSecret: string } | undefined,
    /** The secret Photon honors: a rotation revokes the one before it. */
    liveSecret: undefined as string | undefined,
    /** Create bodies by idempotency key, to refuse a reused key with another body like Photon does. */
    createBodies: new Map<string, string>(),
    /** While set, a create waits for it, or for the App to give up on the call. */
    createGate: undefined as Promise<void> | undefined,
    lostOnce: false,
  };
  const { privateKey } = await generateKeyPair("ES256", { extractable: true });
  const rotatedSecret = newWebhookSecret();

  const photon = fakeFetch({
    [`POST ${API}/v1/installation-requests/redeem`]: () =>
      json({ status: "created", installationId: "pho_ain_1", clientId: "client_1", clientSecret: "m2m-secret" }),
    [`POST ${API}/v1/installation-requests`]: async (request) => {
      const body = (await request.json()) as { state: string };
      return json({ requestId: "pho_air_1", appId: "pho_app_test", appVersion: "1", redirectUri: `${PUBLIC}/callback`, state: body.state, createdAt: "t" }, 201);
    },
    [`POST ${TOKEN_URL}`]: () =>
      state.revoked ? json({ error: "invalid_client" }, 401) : json({ access_token: "app-token", expires_in: 300 }),
    [`GET ${API}/v1/organizations/current`]: (request) =>
      !state.revoked && request.headers.get("authorization") === "Bearer app-token"
        ? json({ organizationId: ORG_ID, name: "Test Org", avatarUrl: null, createdAt: "t", updatedAt: "t", version: "1" })
        : json({ code: "UNAUTHORIZED" }, 401),
    [`GET ${API}/v1/organizations/${ORG_ID}/projects`]: () =>
      json({ projects: [{ projectId: PROJECT_ID, organizationId: ORG_ID, name: "Test Project", deletedAt: null }] }),
    [`POST ${API}/v1/projects/${PROJECT_ID}/webhooks/destinations`]: async (request) => {
      if (state.destinationsApiStatus && state.destinationsApiStatus >= 400) {
        return json({ code: "FORBIDDEN", title: "Forbidden" }, state.destinationsApiStatus);
      }
      if (state.createGate) {
        const aborted = new Promise<never>((_, reject) =>
          request.signal.addEventListener("abort", () => reject(request.signal.reason)),
        );
        await Promise.race([state.createGate, aborted]);
      }
      const body = await request.text();
      const { url } = JSON.parse(body) as { url: string };
      const idempotencyKey = request.headers.get("idempotency-key")!;
      const seen = state.createBodies.get(idempotencyKey);
      if (seen !== undefined && seen !== body) return json({ code: "IDEMPOTENCY_KEY_REUSED" }, 422);
      state.createBodies.set(idempotencyKey, body);
      const replayedUrl = options.replayedUrl ?? (options.replayedKey && `${PUBLIC}/webhooks/photon/${options.replayedKey}`);
      if (replayedUrl || (options.idempotent && state.first)) {
        const replay = { id: "pho_whd_1", projectId: PROJECT_ID, url: replayedUrl || state.first!.url };
        return json(options.replayOmitsSecret ? replay : { ...replay, signingSecret: null }, 201);
      }
      state.first = { url: options.createdUrl ?? url, signingSecret: newWebhookSecret() };
      state.liveSecret = state.first.signingSecret;
      if (options.loseFirstCreate && state.createBodies.size === 1 && !state.lostOnce) {
        state.lostOnce = true;
        return json({ code: "UNAVAILABLE" }, 503);
      }
      return json({ id: "pho_whd_1", projectId: PROJECT_ID, url: state.first.url, signingSecret: state.first.signingSecret }, 201);
    },
    [`POST ${API}/v1/projects/${PROJECT_ID}/webhooks/destinations/pho_whd_1/secret-rotations`]: () => {
      state.liveSecret = rotatedSecret;
      return json({ signingSecret: rotatedSecret, previousSecretExpiresAt: "t" });
    },
  });
  const supermemory = fakeFetch({
    [`POST ${SUPERMEMORY}/ns/`]: () =>
      state.supermemoryStatus === 200 ? json({ id: "doc", status: "queued" }) : json({ error: "busy" }, state.supermemoryStatus),
  });

  const manualSecret = newWebhookSecret();
  const manual: Record<string, ManualDestination> = {
    "test-destination": { organizationId: ORG_ID, projectId: PROJECT_ID, secret: manualSecret },
  };
  const api = createPhotonApi({ apiOrigin: API, fetch: photon.fetch, timeoutMs: options.photonTimeoutMs });
  const provisioner =
    options.mode === "app"
      ? createAppProvisioner({ store, api, dataKey, publicBaseUrl: options.publicBaseUrl ?? PUBLIC, webhookApiVersion: "2026-07-01" })
      : createManualProvisioner(manual);
  const installClient = createInstallationClient({
    apiOrigin: API,
    dashboardOrigin: "https://app.staging.photon.codes",
    appId: "pho_app_test",
    redirectUri: `${PUBLIC}/callback`,
    sign: await createAssertionSigner({ apiOrigin: API, appId: "pho_app_test", keyId: "k", algorithm: "ES256", privateKeyPem: await exportPKCS8(privateKey) }),
    fetch: photon.fetch,
  });
  const installations = createInstallationService({
    store,
    dataKey,
    installations: installClient,
    tokens: createTokenSource({ tokenUrl: TOKEN_URL, fetch: photon.fetch }),
    api,
    provisioner,
  });
  const worker = createRelayWorker({
    store,
    dataKey,
    supermemory: createSupermemoryClient({ apiOrigin: SUPERMEMORY, apiKey: "sm-key", fetch: supermemory.fetch }),
  });
  const app = createApp({
    store,
    dataKey,
    sessionSecret: "s".repeat(32),
    secureCookies: true,
    installClient,
    installations,
    provisioner,
    onQueued: () => {},
  });

  /** Walks the admin through: /install → Photon → /callback. */
  async function install() {
    const start = await app.request("/install");
    expect(start.status).toBe(302);
    expect(start.headers.get("location")).toBe("https://app.staging.photon.codes/organization/install?requestId=pho_air_1");
    const cookie = start.headers.get("set-cookie")!.split(";")[0]!;
    const sent = photon.calls.find((c) => c.url === `${API}/v1/installation-requests`)!;
    const { state: installState } = JSON.parse(sent.body) as { state: string };
    return { cookie, installState };
  }

  async function deliver(secret: string, key: string, body: string, id?: string) {
    return app.request(`/webhooks/photon/${key}`, { method: "POST", body, headers: signedHeaders(secret, body, { id }) });
  }

  return { app, store, state, photon, provisioner, supermemory, worker, installations, install, deliver, manualSecret, rotatedSecret };
}

describe("manual mode, end to end", () => {
  it("installs, then mirrors each inbound message to Supermemory exactly once", async () => {
    const h = await harness({ mode: "manual" });
    const { cookie, installState } = await h.install();

    const callback = await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });
    expect(callback.status).toBe(200);
    const page = await callback.text();
    expect(page).toContain("Installed in Test Org");
    expect(page).toContain("1 hand-made webhook destination");
    // The credential is stored sealed, never as plaintext.
    const row = h.store.getInstallation("pho_ain_1")!;
    expect(row).toMatchObject({ status: "active", organization_id: ORG_ID, organization_name: "Test Org" });
    expect(row.client_secret_sealed).not.toContain("m2m-secret");

    const body = JSON.stringify(messageReceived());
    expect((await h.deliver(h.manualSecret, "test-destination", body, "msg_1")).status).toBe(202);
    // Photon retrying the same webhook-id changes nothing.
    expect((await h.deliver(h.manualSecret, "test-destination", body, "msg_1")).status).toBe(202);
    await h.worker.processOnce();

    expect(h.supermemory.calls).toHaveLength(1);
    const call = h.supermemory.calls[0]!;
    expect(call.url).toBe(`${SUPERMEMORY}/ns/${encodeURIComponent(`photon:${ORG_ID}:pho_usr_01testsender000000000000000`)}/document`);
    expect(call.headers.get("authorization")).toBe("Bearer sm-key");
    expect(JSON.parse(call.body)).toMatchObject({ id: "photon:pho_msg_01testmessage0000000000000", taskType: "memory" });
    expect(h.store.getDelivery("msg_1")).toMatchObject({ status: "done", payload_sealed: null });
  });

  it("refuses a callback from another browser, and webhooks that aren't Photon's", async () => {
    const h = await harness({ mode: "manual" });
    const { installState } = await h.install();
    const other = await h.app.request(`/callback?code=c1&state=${installState}`);
    expect(other.status).toBe(400);
    expect(h.photon.calls.some((c) => c.url.endsWith("/redeem"))).toBe(false);

    const body = JSON.stringify(messageReceived());
    expect((await h.deliver(newWebhookSecret(), "test-destination", body)).status).toBe(401);
    expect((await h.deliver(h.manualSecret, "unknown-destination", body)).status).toBe(404);
  });

  it("treats a cancelled install as nothing installed", async () => {
    const h = await harness({ mode: "manual" });
    const response = await h.app.request("/callback?error=access_denied&state=x");
    expect(await response.text()).toContain("Install cancelled");
    expect(h.store.listInstallations()).toHaveLength(0);
  });

  it("stops relaying once Photon refuses the App's credential (uninstalled)", async () => {
    const h = await harness({ mode: "manual" });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });

    h.state.revoked = true;
    await h.installations.checkAll();
    expect(h.store.getInstallation("pho_ain_1")).toMatchObject({ status: "inactive" });

    await h.deliver(h.manualSecret, "test-destination", JSON.stringify(messageReceived()), "msg_2");
    await h.worker.processOnce();
    expect(h.supermemory.calls).toHaveLength(0);
    expect(h.store.getDelivery("msg_2")).toMatchObject({ status: "skipped", payload_sealed: null });
  });

  it("retries Supermemory's 5xx later and gives up on a 4xx", async () => {
    const h = await harness({ mode: "manual" });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });

    h.state.supermemoryStatus = 503;
    await h.deliver(h.manualSecret, "test-destination", JSON.stringify(messageReceived({ messageId: "pho_msg_a" })), "msg_a");
    await h.worker.processOnce();
    expect(h.store.getDelivery("msg_a")).toMatchObject({ status: "pending", attempts: 1 });

    h.state.supermemoryStatus = 401;
    await h.deliver(h.manualSecret, "test-destination", JSON.stringify(messageReceived({ messageId: "pho_msg_b" })), "msg_b");
    await h.worker.processOnce();
    expect(h.store.getDelivery("msg_b")).toMatchObject({ status: "failed" });
  });
});

describe("app mode", () => {
  it("reports Photon refusing the App's token on webhook destinations (today's ENG-4010 block)", async () => {
    const h = await harness({ mode: "app", destinationsApiStatus: 403 });
    const { cookie, installState } = await h.install();
    const page = await (await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } })).text();

    expect(page).toContain("refused");
    expect(page).toContain("ENG-4010");
    const create = h.photon.calls.find((c) => c.url.endsWith("/webhooks/destinations"))!;
    expect(create.headers.get("authorization")).toBe("Bearer app-token");
    expect(create.headers.get("idempotency-key")).toBe(`supermemory:pho_ain_1:${PROJECT_ID}:${PUBLIC}`);
    expect(JSON.parse(create.body)).toMatchObject({ enabledEvents: ["message.received"], apiVersion: "2026-07-01" });
    expect(h.store.destinationsFor("pho_ain_1")).toHaveLength(0);
  });

  it("once Photon allows it, creates one destination per project and relays through it", async () => {
    const h = await harness({ mode: "app" });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });
    const [destination] = h.store.destinationsFor("pho_ain_1");
    expect(destination).toMatchObject({ project_id: PROJECT_ID, destination_id: "pho_whd_1" });

    // A second check doesn't create another.
    await h.installations.checkAll();
    expect(h.photon.calls.filter((c) => c.url.endsWith("/webhooks/destinations"))).toHaveLength(1);
    // A create that returned its secret has nothing to rotate.
    expect(h.photon.calls.some((c) => c.url.endsWith("/secret-rotations"))).toBe(false);
    expect(h.state.liveSecret).toBe(h.state.first!.signingSecret);

    const resolved = createAppProvisioner({
      store: h.store,
      api: createPhotonApi({ apiOrigin: API }),
      dataKey: Buffer.alloc(32),
      publicBaseUrl: PUBLIC,
      webhookApiVersion: "2026-07-01",
    });
    expect(() => resolved.resolve(destination!.key)).toThrow(); // sealed with another key
  });

  it("stores a replayed create under its first key, with a rotated secret", async () => {
    const h = await harness({ mode: "app", replayedKey: "first-run-key" });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });

    const [destination] = h.store.destinationsFor("pho_ain_1");
    expect(destination).toMatchObject({ key: "first-run-key", destination_id: "pho_whd_1" });
    const rotation = h.photon.calls.find((c) => c.url.endsWith("/secret-rotations"))!;
    expect(JSON.parse(rotation.body)).toEqual({ overlapSeconds: 0 });

    const body = JSON.stringify(messageReceived());
    expect((await h.deliver(h.rotatedSecret, "first-run-key", body, "msg_replayed")).status).toBe(202);
  });

  it("refuses a replayed destination whose URL isn't one this App made, without rotating", async () => {
    const h = await harness({ mode: "app", replayedUrl: `${PUBLIC}/somewhere/else` });
    const { cookie, installState } = await h.install();
    const page = await (await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } })).text();

    expect(page).toContain("isn&#39;t one this App made");
    expect(h.store.destinationsFor("pho_ain_1")).toHaveLength(0);
    expect(h.photon.calls.some((c) => c.url.endsWith("/secret-rotations"))).toBe(false);
  });

  it("refuses a destination at another origin than the public URL, without rotating", async () => {
    const h = await harness({ mode: "app", replayedKey: "first-run-key", publicBaseUrl: "https://moved.example" });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });

    expect(h.store.destinationsFor("pho_ain_1")).toHaveLength(0);
    expect(h.photon.calls.some((c) => c.url.endsWith("/secret-rotations"))).toBe(false);
    const outcome = await h.provisioner.ensure(h.store.getInstallation("pho_ain_1")!, "app-token");
    expect(outcome.projects[0]).toMatchObject({ result: "error" });
    expect(outcome.projects[0]!.detail).toContain("https://moved.example");
  });

  it("keeps a secret Photon still honors when two runs ensure the same installation at once", async () => {
    // Photon refuses at first, so the install stores a credential but no destination.
    const h = await harness({ mode: "app", idempotent: true, destinationsApiStatus: 403 });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });
    h.state.destinationsApiStatus = undefined;

    const installation = h.store.getInstallation("pho_ain_1")!;
    // The install callback and the periodic check, side by side.
    await Promise.all([h.provisioner.ensure(installation, "app-token"), h.provisioner.ensure(installation, "app-token")]);

    const [destination] = h.store.destinationsFor("pho_ain_1");
    expect(h.store.destinationsFor("pho_ain_1")).toHaveLength(1);
    // The second run saw the first's destination and left it alone: no replay, no rotation.
    expect(h.photon.calls.some((c) => c.url.endsWith("/secret-rotations"))).toBe(false);
    const body = JSON.stringify(messageReceived());
    expect((await h.deliver(h.state.liveSecret!, destination!.key, body, "msg_overlap")).status).toBe(202);
  });

  it("answers a create whose response was lost with a replay, not IDEMPOTENCY_KEY_REUSED", async () => {
    const h = await harness({ mode: "app", idempotent: true, loseFirstCreate: true });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });
    expect(h.store.destinationsFor("pho_ain_1")).toHaveLength(0);

    await h.installations.checkAll();

    const creates = h.photon.calls.filter((c) => c.url.endsWith("/webhooks/destinations"));
    expect(creates).toHaveLength(2);
    // The same body under the same key, so Photon replays instead of refusing.
    expect(creates[1]!.body).toBe(creates[0]!.body);
    const [destination] = h.store.destinationsFor("pho_ain_1");
    expect(destination!.key).toBe(h.state.first!.url.split("/").at(-1));
    const body = JSON.stringify(messageReceived());
    expect((await h.deliver(h.state.liveSecret!, destination!.key, body, "msg_lost")).status).toBe(202);
  });

  it("treats a replay without a signingSecret field like a null one", async () => {
    const h = await harness({ mode: "app", replayedKey: "first-run-key", replayOmitsSecret: true });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });

    expect(h.store.destinationsFor("pho_ain_1")[0]).toMatchObject({ key: "first-run-key" });
    const body = JSON.stringify(messageReceived());
    expect((await h.deliver(h.rotatedSecret, "first-run-key", body, "msg_no_field")).status).toBe(202);
  });

  it("keeps a fresh create's secret even when Photon answers with another URL", async () => {
    const h = await harness({ mode: "app", createdUrl: "https://elsewhere.example/webhooks/photon/rewritten-key" });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });

    // Stored under the key Photon delivers to, with the secret it showed once; nothing rotated.
    expect(h.store.destinationsFor("pho_ain_1")[0]).toMatchObject({ key: "rewritten-key" });
    expect(h.photon.calls.some((c) => c.url.endsWith("/secret-rotations"))).toBe(false);
  });

  it("stores nothing for an installation removed while its destination was being created", async () => {
    const h = await harness({ mode: "app", destinationsApiStatus: 403 });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });
    h.state.destinationsApiStatus = undefined;

    let answer!: () => void;
    h.state.createGate = new Promise((resolve) => (answer = resolve));
    const installation = h.store.getInstallation("pho_ain_1")!;
    const provisioning = h.provisioner.ensure(installation, "app-token");
    await expect.poll(() => h.photon.calls.filter((c) => c.url.endsWith("/webhooks/destinations")).length).toBe(2);

    // Uninstalled while the create is in flight: release waits for the run, then the run finds
    // the installation gone.
    h.store.setInstallationStatus("pho_ain_1", "inactive", "uninstalled");
    const releasing = h.provisioner.release(installation);
    answer();
    const [outcome] = await Promise.all([provisioning, releasing]);

    expect(outcome.projects[0]).toMatchObject({ result: "error" });
    expect(h.store.destinationsFor("pho_ain_1")).toHaveLength(0);
  });

  it("gives up on a Photon call that never answers, and the next run still gets its turn", async () => {
    const h = await harness({ mode: "app", destinationsApiStatus: 403, photonTimeoutMs: 50 });
    const { cookie, installState } = await h.install();
    await h.app.request(`/callback?code=c1&state=${installState}`, { headers: { cookie } });
    h.state.destinationsApiStatus = undefined;
    h.state.createGate = new Promise(() => {});

    const installation = h.store.getInstallation("pho_ain_1")!;
    const stuck = await h.provisioner.ensure(installation, "app-token");
    expect(stuck.projects[0]).toMatchObject({ result: "error" });

    h.state.createGate = undefined;
    const next = await h.provisioner.ensure(installation, "app-token");
    expect(next.projects[0]).toMatchObject({ result: "created" });
  });
});
