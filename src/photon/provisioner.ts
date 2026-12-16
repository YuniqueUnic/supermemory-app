import type { ManualDestination } from "../config.ts";
import { open, randomToken, seal } from "../crypto.ts";
import type { InstallationRow, Store } from "../db.ts";
import type { PhotonApi } from "./api.ts";
import { PhotonError } from "./http.ts";

/** The key in a destination URL this App made, `…/webhooks/photon/<key>`. */
function keyIn(destinationUrl: string): string | undefined {
  return /\/webhooks\/photon\/([^/?#]+)$/.exec(destinationUrl)?.[1];
}

/** The origin of a URL, or undefined when it doesn't parse. */
function originOf(url: string): string | undefined {
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

/**
 * Runs tasks that share an id one after another. One Node process serves this App
 * (state is a local SQLite file), so an in-process chain is the whole lock.
 */
function createSerializer() {
  const tails = new Map<string, Promise<unknown>>();
  return function serialize<T>(id: string, task: () => Promise<T>): Promise<T> {
    const run = (tails.get(id) ?? Promise.resolve()).then(task);
    const tail = run.catch(() => {});
    tails.set(id, tail);
    void tail.then(() => {
      if (tails.get(id) === tail) tails.delete(id);
    });
    return run;
  };
}

/** Where a webhook arriving at `/webhooks/photon/:key` came from, and how to check it. */
export interface ResolvedDestination {
  organizationId: string;
  projectId: string;
  secret: string;
}

export interface ProjectOutcome {
  projectId: string;
  projectName: string;
  result: "created" | "existing" | "refused" | "error";
  detail?: string;
}

export interface ProvisionReport {
  mode: "manual" | "app";
  summary: string;
  projects: ProjectOutcome[];
}

/**
 * Gets `message.received` webhooks pointed at this service. The one seam
 * between what works today (`manual`) and what Photon doesn't allow an App
 * yet (`app`, ENG-4010).
 */
export interface WebhookProvisioner {
  mode: "manual" | "app";
  resolve(key: string): ResolvedDestination | null;
  /** After install, and on each health check while the installation is active. */
  ensure(installation: InstallationRow, token: string): Promise<ProvisionReport>;
  /** Once an installation is gone: stop accepting its webhooks. */
  release(installation: InstallationRow): void;
}

/** Destinations someone created by hand in Photon's Webhooks page, from config. */
export function createManualProvisioner(destinations: Record<string, ManualDestination>): WebhookProvisioner {
  return {
    mode: "manual",
    resolve: (key) => (Object.hasOwn(destinations, key) ? destinations[key]! : null),
    async ensure(installation) {
      const mine = Object.values(destinations).filter((d) => d.organizationId === installation.organization_id);
      return {
        mode: "manual",
        summary:
          mine.length > 0
            ? `${mine.length} hand-made webhook destination(s) are configured for this organization.`
            : "No webhook destination is configured for this organization yet. Create one by hand in a project's Webhooks page and add it to MANUAL_DESTINATIONS.",
        projects: mine.map((d) => ({ projectId: d.projectId, projectName: d.projectId, result: "existing" })),
      };
    },
    release() {},
  };
}

/**
 * The App creates a `message.received` destination in each of the
 * organization's projects with its own token. Photon refuses an App's token
 * on webhook destinations today, so expect `refused` until ENG-4010's backend
 * change lands.
 */
export function createAppProvisioner(options: {
  store: Store;
  api: PhotonApi;
  dataKey: Buffer;
  publicBaseUrl: string;
  webhookApiVersion: string;
}): WebhookProvisioner {
  const { store, api, dataKey } = options;
  const publicOrigin = new URL(options.publicBaseUrl).origin;
  // The install callback and the periodic check can reach the same installation at once. A
  // replayed create rotates the secret and revokes the one the other run just stored, so
  // `ensure` runs one at a time per installation; the later run then sees `have` and skips.
  const oneAtATime = createSerializer();

  async function provision(installation: InstallationRow, token: string): Promise<ProvisionReport> {
    const organizationId = installation.organization_id;
    if (!organizationId) {
      return { mode: "app", summary: "The installation's organization isn't known yet.", projects: [] };
    }
    const have = new Set(store.destinationsFor(installation.installation_id).map((row) => row.project_id));
    const projects = await api.listProjects(token, organizationId);
    const outcomes: ProjectOutcome[] = [];

    for (const project of projects) {
      if (have.has(project.projectId)) {
        outcomes.push({ projectId: project.projectId, projectName: project.name, result: "existing" });
        continue;
      }
      const key = randomToken(18);
      try {
        const created = await api.createWebhookDestination(
          token,
          project.projectId,
          {
            name: "Supermemory",
            description: "Mirrors inbound messages to Supermemory (experimental App, ENG-4010).",
            url: new URL(`/webhooks/photon/${key}`, options.publicBaseUrl).href,
            apiVersion: options.webhookApiVersion,
          },
          // One destination per installation and project, even if this runs twice.
          `supermemory:${installation.installation_id}:${project.projectId}`,
        );
        // A run after one that created the destination but failed before storing it gets a
        // replay: the first destination, at the first run's URL, and no secret. Its URL carries
        // the key to store, so this run's own key is never right for it. The first secret was
        // never kept, so mint one.
        const replayed = created.signingSecret === null;
        const urlKey = keyIn(created.url);
        if (replayed && !urlKey) {
          throw new Error(`Photon replayed a destination whose URL (${created.url}) isn't one this App made.`);
        }
        if (originOf(created.url) !== publicOrigin) {
          throw new Error(
            `The destination Photon returned points at ${created.url}, not at ${publicOrigin}. ` +
              "The public URL changed since it was created; remove that destination in Photon.",
          );
        }
        const secret =
          created.signingSecret ??
          (await api.rotateWebhookSigningSecret(token, project.projectId, created.id, randomToken(18))).signingSecret;
        if (!secret) throw new Error("Photon returned no signing secret for the destination; the next check tries again.");
        store.insertDestination({
          key: replayed ? urlKey! : key,
          organization_id: organizationId,
          project_id: project.projectId,
          installation_id: installation.installation_id,
          destination_id: created.id,
          secret_sealed: seal(dataKey, secret),
        });
        outcomes.push({ projectId: project.projectId, projectName: project.name, result: "created" });
      } catch (error) {
        const refused = error instanceof PhotonError && (error.status === 401 || error.status === 403);
        outcomes.push({
          projectId: project.projectId,
          projectName: project.name,
          result: refused ? "refused" : "error",
          detail: error instanceof Error ? error.message : String(error),
        });
      }
    }

    const refused = outcomes.filter((o) => o.result === "refused").length;
    return {
      mode: "app",
      summary:
        refused > 0
          ? `Photon refused the App's token on webhook destinations in ${refused} of ${outcomes.length} project(s). ` +
            "Apps can't create webhooks yet; this is what ENG-4010 is blocked on."
          : `${outcomes.filter((o) => o.result !== "error").length} of ${outcomes.length} project(s) have a destination.`,
      projects: outcomes,
    };
  }

  return {
    mode: "app",
    resolve(key) {
      const row = store.getDestination(key);
      if (!row) return null;
      return { organizationId: row.organization_id, projectId: row.project_id, secret: open(dataKey, row.secret_sealed) };
    },

    ensure: (installation, token) => oneAtATime(installation.installation_id, () => provision(installation, token)),

    release(installation) {
      // The App's token is revoked by now, so Photon's destinations can't be
      // deleted from here; forgetting them makes this service refuse their
      // webhooks. Removing them in Photon is part of the ENG-4010 ask.
      for (const row of store.destinationsFor(installation.installation_id)) store.deleteDestination(row.key);
    },
  };
}
