import fetch, { FormData, fileFrom } from "node-fetch";
import { stat } from "fs/promises";
import { basename, extname, isAbsolute } from "path";

// H1_API_BASE is only for the tests, which run against a local mock
const H1_BASE = process.env.H1_API_BASE ?? "https://api.hackerone.com/v1";

// ── Simple in-memory cache ────────────────────────────────────────
interface CacheEntry {
  data: any;
  expiresAt: number;
}
const cache = new Map<string, CacheEntry>();
const CACHE_TTL_MS = 60_000; // 1 minute

function cacheGet(key: string): any | undefined {
  const entry = cache.get(key);
  if (!entry) return undefined;
  if (Date.now() > entry.expiresAt) {
    cache.delete(key);
    return undefined;
  }
  return entry.data;
}

function cacheSet(key: string, data: any): void {
  cache.set(key, { data, expiresAt: Date.now() + CACHE_TTL_MS });
}

function cacheInvalidatePrefix(prefix: string): void {
  for (const key of cache.keys()) {
    if (key.startsWith(prefix)) cache.delete(key);
  }
}

// ── Auth ──────────────────────────────────────────────────────────
function getAuth(): string {
  const username = process.env.H1_USERNAME;
  const token = process.env.H1_API_TOKEN;
  if (!username || !token) {
    throw new Error(
      "Missing H1_USERNAME or H1_API_TOKEN environment variables"
    );
  }
  return Buffer.from(`${username}:${token}`).toString("base64");
}

// ── HTTP helpers with retry + backoff ─────────────────────────────
export async function h1Fetch(
  path: string,
  params?: Record<string, string>,
  options?: { skipCache?: boolean }
): Promise<any> {
  const url = new URL(`${H1_BASE}${path}`);
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v != null && v !== "") url.searchParams.set(k, v);
    }
  }

  const cacheKey = url.toString();
  if (!options?.skipCache) {
    const cached = cacheGet(cacheKey);
    if (cached) return cached;
  }

  let lastErr: Error | null = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt > 0) {
      await sleep(1000 * Math.pow(2, attempt)); // 2s, 4s
    }
    try {
      const res = await fetch(url.toString(), {
        headers: {
          Authorization: `Basic ${getAuth()}`,
          Accept: "application/json",
        },
      });

      if (res.status === 429) {
        const retryAfter = res.headers.get("retry-after");
        const waitMs = retryAfter ? parseInt(retryAfter, 10) * 1000 : 5000;
        await sleep(waitMs);
        continue;
      }

      if (!res.ok) {
        const body = await res.text();
        throw new Error(`HackerOne API error ${res.status}: ${body}`);
      }

      const json = await res.json();
      cacheSet(cacheKey, json);
      return json;
    } catch (err: any) {
      lastErr = err;
      if (err.message?.includes("HackerOne API error")) throw err;
    }
  }
  throw lastErr ?? new Error("h1Fetch failed after retries");
}

// Writes are never resent after a network error: the request may already have
// reached HackerOne, and sending it again could post a comment or report twice.
// Only a 429 (request not processed) is retried.
async function h1Write(
  method: "POST" | "PATCH" | "DELETE",
  path: string,
  body?: string | FormData
): Promise<any> {
  const headers: Record<string, string> = {
    Authorization: `Basic ${getAuth()}`,
    Accept: "application/json",
  };
  // For FormData, fetch sets the multipart Content-Type and boundary itself
  if (typeof body === "string") headers["Content-Type"] = "application/json";

  for (let attempt = 0; attempt < 3; attempt++) {
    let res;
    let text: string;
    try {
      res = await fetch(`${H1_BASE}${path}`, { method, headers, body });
      text = await res.text();
    } catch (err: any) {
      throw new Error(
        `Network error on ${method} ${path}: ${err.message}. The outcome is unknown: check HackerOne before sending it again.`
      );
    }

    if (res.status === 429) {
      const retryAfter = res.headers.get("retry-after");
      const waitMs = retryAfter ? parseInt(retryAfter, 10) * 1000 : 5000;
      if (attempt === 2 || waitMs > 60_000) {
        throw new Error(
          `HackerOne API error 429: rate limited, nothing was sent (retry-after: ${retryAfter ?? "unknown"})`
        );
      }
      await sleep(waitMs);
      continue;
    }

    if (!res.ok) {
      throw new Error(`HackerOne API error ${res.status}: ${text}`);
    }

    // Invalidate caches that may be stale after a write
    cacheInvalidatePrefix(`${H1_BASE}/hackers/me/reports`);
    cacheInvalidatePrefix(`${H1_BASE}/hackers/reports`);

    return text ? JSON.parse(text) : {};
  }
  throw new Error(`${method} ${path} was not sent`);
}

function h1Post(path: string, body: any): Promise<any> {
  return h1Write("POST", path, JSON.stringify(body));
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

// ── Auto-pagination helper ────────────────────────────────────────
export async function h1FetchAllPages(
  path: string,
  extraParams?: Record<string, string>,
  maxPages = 20
): Promise<any[]> {
  const all: any[] = [];
  for (let page = 1; page <= maxPages; page++) {
    const params: Record<string, string> = {
      "page[size]": "100",
      "page[number]": String(page),
      ...extraParams,
    };
    const data = await h1Fetch(path, params);
    if (!data.data || data.data.length === 0) break;
    all.push(...data.data);
    if (data.data.length < 100) break; // last page
  }
  return all;
}

// ── List / search reports ──────────────────────────────────────────
export interface SearchReportsOpts {
  query?: string;
  program?: string;
  severity?: string;
  state?: string;
  needs_action?: boolean;
  page_size?: number;
  page_number?: number;
  sort?: string;
}

const REPORT_SORTS = ["created_at", "submitted_at", "last_public_activity_at"];

// The API lists the oldest reports first unless it is told otherwise
function reportSort(sort = "-created_at"): string {
  const desc = sort.startsWith("-");
  const field = sort.replace(/^-/, "").replace(/^reports\./, "");
  if (!REPORT_SORTS.includes(field)) {
    throw new Error(
      `sort must be one of ${REPORT_SORTS.join(", ")} (prefix with - for newest first)`
    );
  }
  return desc ? `-${field}` : field;
}

export async function searchReports(opts: SearchReportsOpts = {}) {
  const size = opts.page_size ?? 25;
  const page = opts.page_number ?? 1;
  const params: Record<string, string> = { sort: reportSort(opts.sort) };
  if (opts.program) params["filter[program][]"] = assertHandle(opts.program);
  if (opts.severity) params["filter[severity][]"] = opts.severity;
  if (opts.state) params["filter[state][]"] = opts.state;
  if (opts.needs_action) params["filter[needs_action]"] = "true";

  const fetchPage = async (n: number, perPage: number): Promise<any[]> => {
    const res = await h1Fetch("/hackers/me/reports", {
      ...params,
      "page[size]": String(perPage),
      "page[number]": String(n),
    });
    return (res.data ?? []).map(mapReportSummary);
  };

  let reports: any[];
  if (!opts.query) {
    reports = await fetchPage(page, size);
  } else {
    // The API has no keyword filter, so read page by page until there is enough
    const q = opts.query.toLowerCase();
    const wanted = page * size;
    const found: any[] = [];
    for (let n = 1; n <= 50 && found.length < wanted; n++) {
      const batch = await fetchPage(n, 100);
      found.push(
        ...batch.filter((r) =>
          [r.title, r._vuln_info, r.weakness].some((s) =>
            s?.toLowerCase().includes(q)
          )
        )
      );
      if (batch.length < 100) break;
    }
    reports = found.slice(wanted - size, wanted);
  }

  return reports.map(({ _vuln_info, ...rest }) => rest);
}

function mapReportSummary(r: any) {
  const bounty = r.relationships?.bounties?.data?.[0]?.attributes;
  return {
    id: r.id,
    title: r.attributes.title,
    state: r.attributes.state,
    substate: r.attributes.substate,
    severity:
      r.relationships?.severity?.data?.attributes?.rating ??
      r.attributes.severity_rating ??
      null,
    created_at: r.attributes.created_at,
    disclosed_at: r.attributes.disclosed_at,
    bounty_awarded_at: r.attributes.bounty_awarded_at,
    bounty_amount: bounty?.amount ?? null,
    bounty_bonus: bounty?.bonus_amount ?? null,
    _vuln_info: r.attributes.vulnerability_information,
    weakness: r.relationships?.weakness?.data?.attributes?.name ?? null,
    program: r.relationships?.program?.data?.attributes?.handle ?? null,
  };
}

// ── Get single report (with full CVSS + bounty) ──────────────────
export async function getReport(reportId: string) {
  const data = await h1Fetch(`/hackers/reports/${reportId}`);
  const r = data.data;
  const attrs = r.attributes;
  const sev = r.relationships?.severity?.data?.attributes;
  const bounty = r.relationships?.bounties?.data?.[0]?.attributes;
  const attachments = r.relationships?.attachments?.data ?? [];

  return {
    id: r.id,
    title: attrs.title,
    state: attrs.state,
    created_at: attrs.created_at,
    closed_at: attrs.closed_at,
    triaged_at: attrs.triaged_at,
    bounty_awarded_at: attrs.bounty_awarded_at,
    disclosed_at: attrs.disclosed_at,
    severity: sev?.rating ?? null,
    cvss_score: sev?.score ?? null,
    cvss_vector: sev?.attack_vector
      ? {
          attack_vector: sev.attack_vector,
          attack_complexity: sev.attack_complexity,
          privileges_required: sev.privileges_required,
          user_interaction: sev.user_interaction,
          scope: sev.scope,
          confidentiality: sev.confidentiality,
          integrity: sev.integrity,
          availability: sev.availability,
        }
      : null,
    bounty_amount: bounty?.amount ?? null,
    bounty_bonus: bounty?.bonus_amount ?? null,
    vulnerability_information: attrs.vulnerability_information,
    impact: attrs.impact,
    weakness: r.relationships?.weakness?.data?.attributes?.name ?? null,
    weakness_id:
      r.relationships?.weakness?.data?.attributes?.external_id ?? null,
    program: r.relationships?.program?.data?.attributes?.handle ?? null,
    structured_scope:
      r.relationships?.structured_scope?.data?.attributes?.asset_identifier ??
      null,
    structured_scope_type:
      r.relationships?.structured_scope?.data?.attributes?.asset_type ?? null,
    attachments: attachments.map((a: any) => ({
      id: a.id,
      file_name: a.attributes?.file_name,
      content_type: a.attributes?.content_type,
      file_size: a.attributes?.file_size,
      expiring_url: a.attributes?.expiring_url,
    })),
  };
}

// ── Get report activities (comments, state changes) ────────────────
export async function getReportActivities(
  reportId: string,
  _pageSize = 50
) {
  const data = await h1Fetch(`/hackers/reports/${reportId}`);
  const activities = data.data?.relationships?.activities?.data ?? [];

  return activities.map((a: any) => ({
    id: a.id,
    type: a.type,
    message: a.attributes.message,
    created_at: a.attributes.created_at,
    internal: a.attributes.internal,
    automated_response: a.attributes.automated_response,
    actor_type: a.relationships?.actor?.data?.type ?? null,
    actor:
      a.relationships?.actor?.data?.attributes?.username ??
      a.relationships?.actor?.data?.attributes?.name ??
      null,
  }));
}

// ── List programs (auto-paginated) ────────────────────────────────
export async function listPrograms(pageSize = 50) {
  const allData = await h1FetchAllPages("/hackers/programs");

  const programs = allData.map((p: any) => ({
    id: p.id,
    handle: p.attributes.handle,
    name: p.attributes.name,
    offers_bounties: p.attributes.offers_bounties,
    state: p.attributes.state,
    started_accepting_at: p.attributes.started_accepting_at,
    submission_state: p.attributes.submission_state,
  }));

  // If caller requested a specific size, respect it
  if (pageSize && pageSize < programs.length) {
    return programs.slice(0, pageSize);
  }
  return programs;
}

// ── Get program details ───────────────────────────────────────────
export async function getProgramDetails(handle: string) {
  const data = await h1Fetch(`/hackers/programs/${handle}`);
  const p = data.data;
  const attrs = p.attributes;

  return {
    id: p.id,
    handle: attrs.handle,
    name: attrs.name,
    url: attrs.url,
    offers_bounties: attrs.offers_bounties,
    state: attrs.state,
    submission_state: attrs.submission_state,
    started_accepting_at: attrs.started_accepting_at,
    policy: attrs.policy,
    response_efficiency_percentage: attrs.response_efficiency_percentage,
    average_time_to_first_program_response:
      attrs.average_time_to_first_program_response,
    average_time_to_report_resolved: attrs.average_time_to_report_resolved,
    average_time_to_bounty_awarded: attrs.average_time_to_bounty_awarded,
    allow_bounty_splitting: attrs.allow_bounty_splitting,
    bookmarked: attrs.bookmarked,
  };
}

// ── Get program scope (auto-paginated) ────────────────────────────
export async function getProgramScope(handle: string, pageSize = 100) {
  const allData = await h1FetchAllPages(
    `/hackers/programs/${handle}/structured_scopes`
  );

  const scopes = allData.map((s: any) => ({
    id: s.id,
    asset_type: s.attributes.asset_type,
    asset_identifier: s.attributes.asset_identifier,
    eligible_for_bounty: s.attributes.eligible_for_bounty,
    eligible_for_submission: s.attributes.eligible_for_submission,
    instruction: s.attributes.instruction,
    max_severity: s.attributes.max_severity,
    created_at: s.attributes.created_at,
  }));

  if (pageSize && pageSize < scopes.length) {
    return scopes.slice(0, pageSize);
  }
  return scopes;
}

// ── Get program weaknesses (auto-paginated) ───────────────────────
export async function getProgramWeaknesses(handle: string, pageSize = 100) {
  const allData = await h1FetchAllPages(
    `/hackers/programs/${handle}/weaknesses`
  );

  const weaknesses = allData.map((w: any) => ({
    id: w.id,
    name: w.attributes.name,
    description: w.attributes.description,
    external_id: w.attributes.external_id,
  }));

  if (pageSize && pageSize < weaknesses.length) {
    return weaknesses.slice(0, pageSize);
  }
  return weaknesses;
}

// ── Get earnings ──────────────────────────────────────────────────
export async function getEarnings(pageSize = 100) {
  const data = await h1Fetch("/hackers/payments/earnings", {
    "page[size]": String(pageSize),
  });

  return data.data.map((e: any) => ({
    id: e.id,
    amount: e.attributes.amount,
    awarded_by: e.attributes.awarded_by_name,
    created_at: e.attributes.created_at,
    currency:
      e.relationships?.program?.data?.attributes?.currency ?? null,
    program: e.relationships?.program?.data?.attributes?.handle ?? null,
  }));
}

// ── Get hacker profile ────────────────────────────────────────────
export async function getHackerProfile() {
  const data = await h1Fetch("/hackers/me");
  const u = data.data;
  const attrs = u.attributes;

  return {
    id: u.id,
    username: attrs.username,
    name: attrs.name,
    bio: attrs.bio,
    reputation: attrs.reputation,
    signal: attrs.signal,
    impact: attrs.impact,
    rank: attrs.rank,
    created_at: attrs.created_at,
    hackerone_triager: attrs.hackerone_triager,
  };
}

// ── Get balance ───────────────────────────────────────────────────
export async function getBalance() {
  const data = await h1Fetch("/hackers/payments/balance");
  // The balance endpoint may return differently; handle both formats
  if (data.data) {
    const attrs = data.data.attributes ?? data.data;
    return {
      balance: attrs.balance ?? attrs.amount ?? null,
      currency: attrs.currency ?? null,
      pending: attrs.pending ?? null,
    };
  }
  return data;
}

// ── Get report summary (condensed for Claude context) ──────────────
export async function getReportSummary(reportId: string) {
  const report = await getReport(reportId);
  const activities = await getReportActivities(reportId);

  const comments = activities.filter(
    (a: any) =>
      a.message &&
      !a.automated_response &&
      (a.type === "activity-comment" ||
        a.type === "activity-bug-triaged" ||
        a.type === "activity-bug-resolved" ||
        a.type === "activity-bounty-awarded")
  );

  return {
    ...report,
    conversation: comments.map((c: any) => ({
      from: c.actor ?? c.actor_type,
      type: c.type.replace("activity-", ""),
      message: c.message,
      date: c.created_at,
    })),
  };
}

// ── Submit report ─────────────────────────────────────────────────
export interface CustomFieldValue {
  custom_field_attribute_id: number;
  value?: string;
}

export async function submitReport(opts: {
  program_handle: string;
  title: string;
  vulnerability_information: string;
  impact?: string;
  severity_rating?: string;
  weakness_id?: string;
  structured_scope_id?: string;
  custom_field_values?: CustomFieldValue[];
  poc_files?: string[];
}) {
  await refuseSecondFiling(opts.program_handle, opts.title);

  const relationships: any = {
    program: {
      data: {
        type: "program",
        attributes: { handle: opts.program_handle },
      },
    },
  };
    // NOTE: the hacker report-submission API expects weakness_id / structured_scope_id
    // as integer ATTRIBUTES, not as JSON:API relationships. Sending them as
    // relationships makes the API respond 422 "Weakness can't be blank".

  const severity: any = {};
  if (opts.severity_rating) {
    severity.rating = opts.severity_rating;
  }

  const body = {
    data: {
      type: "report",
      attributes: {
        team_handle: opts.program_handle,
        title: opts.title,
        vulnerability_information: opts.vulnerability_information,
        impact: opts.impact ?? "",
        severity_rating: opts.severity_rating,
        ...(opts.weakness_id ? { weakness_id: Number(opts.weakness_id) } : {}),
        ...(opts.structured_scope_id ? { structured_scope_id: Number(opts.structured_scope_id) } : {}),
        ...(opts.custom_field_values?.length ? { custom_field_values: opts.custom_field_values } : {}),
      },
      relationships,
    },
  };

  const result = await h1Post("/hackers/reports", body);
  const r = result.data;
  return {
    id: r.id,
    title: r.attributes?.title,
    state: r.attributes?.state,
    url: `https://hackerone.com/reports/${r.id}`,
    filed_as: await filedAs(r.id),
    // Never a reason to refuse: the report is filed either way
    poc: await pocReminder(r.id, opts.poc_files),
  };
}

// A call can time out after the report went in. Trying again must not file it twice.
async function refuseSecondFiling(handle: string, title: string) {
  const mine = await h1Fetch(
    "/hackers/me/reports",
    { "page[size]": "25", sort: "-created_at", "filter[program][]": handle },
    { skipCache: true }
  ).catch(() => null);
  const dayAgo = Date.now() - 24 * 3600 * 1000;
  const twin = (mine?.data ?? []).find(
    (r: any) =>
      r.attributes?.title?.trim() === title.trim() &&
      Date.parse(r.attributes?.created_at) > dayAgo
  );
  if (twin) {
    throw new Error(
      `Not filed: you already filed a report with this title in the last 24 hours (${twin.id}). If it is the same bug, only add what is missing there. If it is another bug, give it its own title.`
    );
  }
}

// What HackerOne really stored. Read back, because a draft gets its own guesses
async function filedAs(reportId: string) {
  const res = await h1Fetch(`/hackers/reports/${reportId}`, undefined, {
    skipCache: true,
  }).catch(() => null);
  const rel = res?.data?.relationships;
  if (!rel) return undefined;
  const severity = rel.severity?.data?.attributes;
  const fields = {
    severity: severity?.rating ?? null,
    weakness: rel.weakness?.data?.attributes?.name ?? null,
    asset: rel.structured_scope?.data?.attributes?.asset_identifier ?? null,
  };
  return {
    ...fields,
    cvss: severity?.cvss_vector_string ?? null,
    files_on_report: rel.attachments?.data?.length ?? 0,
    missing: Object.entries(fields)
      .filter(([, value]) => !value)
      .map(([name]) => name),
  };
}

// The API takes no files on a direct submission, so say what is still to do
async function pocReminder(reportId: string, files: string[] = []) {
  const problems = await fileProblems(files);
  return {
    attached: false,
    files,
    ...(problems.length && { problems }),
    next: `The report is filed, but it has no PoC file yet. Now post ${files.length ? "these files" : "the PoC (screenshot, video or script)"} on report ${reportId} with add_comment_with_files. Do not submit the report again.`,
  };
}

// ── Add comment to report ─────────────────────────────────────────
export async function addComment(reportId: string, message: string) {
  assertId(reportId, "report_id");
  const body = {
    data: {
      type: "activity-comment",
      attributes: {
        message,
      },
    },
  };

  const result = await h1Post(
    `/hackers/reports/${reportId}/activities`,
    body
  );
  return {
    id: result.data?.id,
    type: result.data?.type,
    message: result.data?.attributes?.message,
    created_at: result.data?.attributes?.created_at,
  };
}

// ── Search disclosed reports ──────────────────────────────────────
export async function searchDisclosedReports(opts: {
  program?: string;
  query?: string;
  page_size?: number;
}) {
  // The hacktivity endpoint for disclosed reports
  const params: Record<string, string> = {
    "page[size]": String(opts.page_size ?? 25),
  };
  // Filters go in a Lucene query; the endpoint ignores filter[...] parameters
  params.queryString = [
    "disclosed:true",
    opts.program && `team_handle:${assertHandle(opts.program)}`,
    opts.query && `(${opts.query})`,
  ]
    .filter(Boolean)
    .join(" AND ");

  const data = await h1Fetch("/hackers/hacktivity", params, {
    skipCache: true,
  });
  return (data.data ?? []).map((r: any) => ({
    id: r.id,
    title: r.attributes?.title ?? r.attributes?.raw_title,
    severity: r.attributes?.severity_rating,
    disclosed_at: r.attributes?.disclosed_at,
    total_awarded_amount: r.attributes?.total_awarded_amount,
    upvotes: r.attributes?.votes,
    url: r.attributes?.url ?? `https://hackerone.com/reports/${r.id}`,
    reporter:
      r.relationships?.reporter?.data?.attributes?.username ?? null,
    program:
      r.relationships?.team?.data?.attributes?.handle ??
      r.relationships?.program?.data?.attributes?.handle ??
      null,
    weakness: r.attributes?.cwe ?? null,
  }));
}

// ── Helpers for the endpoints below ───────────────────────────────
export function assertId(value: string, name: string): string {
  if (!/^\d+$/.test(value)) throw new Error(`${name} must be a numeric ID`);
  return value;
}

export function assertHandle(handle: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(handle)) {
    throw new Error("program handle may only contain letters, digits, - and _");
  }
  return handle;
}

// JSON:API resource -> flat object, relationships included
function flatten(resource: any): any {
  if (!resource || typeof resource !== "object") return resource;
  // Some endpoints (payouts) return plain objects, not JSON:API resources
  if (!resource.attributes && !resource.relationships) return resource;
  const out: Record<string, any> = {
    id: resource.id,
    type: resource.type,
    ...resource.attributes,
  };
  for (const [name, rel] of Object.entries<any>(resource.relationships ?? {})) {
    const data = rel?.data;
    out[name] = Array.isArray(data) ? data.map(flatten) : flatten(data);
  }
  return out;
}

function shape(res: any): any {
  if (Array.isArray(res?.data)) {
    return { items: res.data.map(flatten), next: res.links?.next ?? null };
  }
  return res?.data ? flatten(res.data) : res;
}

export interface PageOpts {
  page_number?: number;
  page_size?: number;
}

function pageParams(opts: PageOpts): Record<string, string> {
  const params: Record<string, string> = {};
  if (opts.page_number) params["page[number]"] = String(opts.page_number);
  if (opts.page_size) params["page[size]"] = String(opts.page_size);
  return params;
}

async function getFresh(path: string, params?: Record<string, string>) {
  return shape(await h1Fetch(path, params, { skipCache: true }));
}

// ── Invitations, notifications, payouts ───────────────────────────
export async function getInvitations(
  opts: PageOpts & { type?: string; state?: string; program?: string } = {}
) {
  const params = pageParams(opts);
  if (opts.type) params["filter[type]"] = opts.type;
  if (opts.state) params["filter[state]"] = opts.state;
  if (opts.program) params["filter[program]"] = assertHandle(opts.program);
  return getFresh("/hackers/me/invitations", params);
}

export async function getNotifications(
  opts: PageOpts & { unread?: boolean; created_after?: string } = {}
) {
  const params = pageParams(opts);
  if (opts.unread !== undefined) params["filter[unread]"] = String(opts.unread);
  if (opts.created_after) params["filter[created_after]"] = opts.created_after;
  return getFresh("/hackers/me/notifications", params);
}

export async function getPayouts(opts: PageOpts = {}) {
  return getFresh("/hackers/payments/payouts", pageParams(opts));
}

// ── Program details ───────────────────────────────────────────────
export type ProgramResource =
  | "bounty_table"
  | "custom_fields"
  | "policy_versions"
  | "scope_exclusions"
  | "updates";

export async function getProgramResource(
  handle: string,
  resource: ProgramResource,
  opts: PageOpts = {}
) {
  return getFresh(
    `/hackers/programs/${assertHandle(handle)}/${resource}`,
    pageParams(opts)
  );
}

// ── Report intents (Report Assistant drafts) ──────────────────────
function intentPath(id?: string): string {
  return id === undefined
    ? "/hackers/report_intents"
    : `/hackers/report_intents/${assertId(id, "report_intent_id")}`;
}

function intentBody(attributes: Record<string, string>): string {
  return JSON.stringify({ data: { type: "report-intent", attributes } });
}

export async function listReportIntents(opts: PageOpts = {}) {
  return getFresh(intentPath(), pageParams(opts));
}

export async function getReportIntent(id: string) {
  return getFresh(intentPath(id));
}

export async function createReportIntent(handle: string, description: string) {
  const body = intentBody({ team_handle: assertHandle(handle), description });
  return shape(await h1Write("POST", intentPath(), body));
}

export async function updateReportIntent(id: string, description: string) {
  return shape(
    await h1Write("PATCH", intentPath(id), intentBody({ description }))
  );
}

export async function deleteReportIntent(id: string) {
  await h1Write("DELETE", intentPath(id));
  return { deleted: id };
}

// Submitting a draft does not return the report, so look it up by its title
async function findFiledDraft(draft: any) {
  if (!draft?.title) return {};
  for (let i = 0; i < 4; i++) {
    if (i) await sleep(1500);
    const mine = await h1Fetch(
      "/hackers/me/reports",
      { "page[size]": "10", sort: "-created_at" },
      { skipCache: true }
    ).catch(() => null);
    if (!mine) return {};
    const hit = (mine.data ?? []).find(
      (r: any) =>
        r.attributes?.title?.trim() === draft.title.trim() &&
        Date.parse(r.attributes?.created_at) > Date.now() - 10 * 60 * 1000
    );
    if (hit) {
      return {
        report_id: hit.id,
        url: `https://hackerone.com/reports/${hit.id}`,
        filed_as: await filedAs(hit.id),
      };
    }
  }
  return {};
}

export async function submitReportIntent(id: string) {
  const draft = await getReportIntent(id).catch(() => null);
  // Only for the reminder below: a failed look-up must not stop the submission
  const files = await listReportIntentAttachments(id).then(
    (a) => a.items?.length as number | undefined,
    () => undefined
  );
  const result = {
    ...shape(await h1Write("POST", `${intentPath(id)}/submit`)),
    ...(await findFiledDraft(draft)),
  };
  if (files !== 0) return result;
  return {
    ...result,
    poc: {
      attached: false,
      next: "The report is filed, but the draft had no files. Post the PoC (screenshot, video or script) on the new report with add_comment_with_files. Do not submit it again.",
    },
  };
}

export async function listReportIntentAttachments(id: string) {
  return getFresh(`${intentPath(id)}/attachments`);
}

const MIME_TYPES: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".mp4": "video/mp4",
  ".mov": "video/quicktime",
  ".webm": "video/webm",
  ".pdf": "application/pdf",
  ".zip": "application/zip",
  ".json": "application/json",
  ".har": "application/json",
  ".html": "text/html",
  ".txt": "text/plain",
  ".md": "text/markdown",
  ".log": "text/plain",
  ".py": "text/plain",
  ".sh": "text/plain",
  ".js": "text/plain",
};

// Returns what is wrong with a file, or null when it can be uploaded
async function fileProblem(filePath: string): Promise<string | null> {
  if (!isAbsolute(filePath)) return `File path must be absolute: ${filePath}`;
  try {
    const info = await stat(filePath);
    if (!info.isFile()) return `Not a file: ${filePath}`;
    if (info.size === 0) return `File is empty: ${filePath}`;
  } catch {
    return `File not found: ${filePath}`;
  }
  return null;
}

export async function fileProblems(filePaths: string[]): Promise<string[]> {
  const found = await Promise.all(filePaths.map(fileProblem));
  return found.filter((p): p is string => p !== null);
}

export async function uploadReportIntentAttachments(
  id: string,
  filePaths: string[]
) {
  const path = `${intentPath(id)}/attachments`;
  const problems = await fileProblems(filePaths);
  if (problems.length) throw new Error(problems.join("; "));
  const form = new FormData();
  for (const filePath of filePaths) {
    const type =
      MIME_TYPES[extname(filePath).toLowerCase()] ?? "application/octet-stream";
    form.append("files[]", await fileFrom(filePath, type), basename(filePath));
  }
  return shape(await h1Write("POST", path, form));
}

export async function deleteReportIntentAttachment(
  id: string,
  attachmentId: string
) {
  await h1Write(
    "DELETE",
    `${intentPath(id)}/attachments/${assertId(attachmentId, "attachment_id")}`
  );
  return { deleted: attachmentId };
}

const DIRECT_ROUTE =
  "File it without a draft instead: after the operator's yes, submit_report with the same files in poc_files. File it one way only, never both.";

// ── Draft with files, ready for the operator's yes ────────────────
export async function prepareReportWithFiles(opts: {
  program_handle: string;
  title: string;
  report: string;
  file_paths: string[];
  wait_seconds?: number;
}) {
  // Check every file first, so a typo does not leave a half-made draft behind
  const problems = await fileProblems(opts.file_paths);
  if (problems.length) {
    throw new Error(`No draft was created. ${problems.join("; ")}`);
  }

  const description = `# ${opts.title}\n\n${opts.report}`;
  const created = await createReportIntent(
    opts.program_handle,
    description
  ).catch((err: any) => {
    throw new Error(`${err.message}. ${DIRECT_ROUTE}`);
  });
  const id = String(created.id);

  try {
    await uploadReportIntentAttachments(id, opts.file_paths);
  } catch (err: any) {
    throw new Error(
      `Draft ${id} was created but the upload failed: ${err.message}. Do not create another draft: retry with upload_report_intent_attachments on ${id}, or remove it with delete_report_intent.`
    );
  }

  const deadline = Date.now() + (opts.wait_seconds ?? 60) * 1000;
  let draft: any;
  let attachments: any;
  try {
    // A failed step (often determine_asset) does not decide it: such drafts
    // still become ready_to_submit, so wait for the state itself
    draft = await getReportIntent(id);
    while (
      draft.state !== "ready_to_submit" &&
      draft.state !== "update_required" &&
      Date.now() < deadline
    ) {
      await sleep(3000);
      draft = await getReportIntent(id);
    }
    attachments = await listReportIntentAttachments(id);
  } catch (err: any) {
    throw new Error(
      `Draft ${id} was created and the files were uploaded, but reading it back failed: ${err.message}. Do not create another draft: check it with get_report_intent.`
    );
  }

  const files = (attachments.items ?? []).map((a: any) => ({
    id: a.id,
    file_name: a.file_name,
    file_size: a.file_size,
  }));
  const ready = draft.state === "ready_to_submit";
  const allFiles = files.length === opts.file_paths.length;
  return {
    report_intent_id: id,
    submitted: false,
    ready: ready && allFiles,
    state: draft.state,
    has_failing_jobs: draft.has_failing_jobs,
    job_status_by_type: draft.job_status_by_type,
    title: draft.title,
    description: draft.description,
    text_changed_by_hackerone: draft.description?.trim() !== description.trim(),
    files,
    next: !allFiles
      ? `Only ${files.length} of ${opts.file_paths.length} files are on the draft. Fix that before submitting.`
      : ready
        ? "HackerOne picks the severity and asset of a draft itself, leaves the weakness empty and often rewrites the text. To keep yours, delete this draft and use submit_report with poc_files. Otherwise get a verdict on it (triage_context with this report_intent_id), show the operator that and the title, description and files above, and only after their yes call submit_report_intent."
        : draft.state === "update_required"
          ? `HackerOne wants more detail before this can be submitted${draft.has_failing_jobs ? ` (failed: ${failedJobs(draft)})` : "; the API does not say what"}. Complete the text with update_report_intent, or delete the draft. ${DIRECT_ROUTE}`
          : "Not ready yet. Check again with get_report_intent; do not create another draft.",
  };
}

function failedJobs(draft: any): string {
  return (
    Object.entries(draft.job_status_by_type ?? {})
      .filter(([, status]) => status === "failed")
      .map(([job]) => job)
      .join(", ") || "unknown step"
  );
}

// ── Open reports that still have no PoC file ──────────────────────
// The raw comments and state changes of a report, never from the cache
export async function getRawActivities(reportId: string): Promise<any[]> {
  const path = `/hackers/reports/${assertId(reportId, "report_id")}`;
  const res = await h1Fetch(path, undefined, { skipCache: true });
  return res.data?.relationships?.activities?.data ?? [];
}

const OPEN_STATES = ["new", "pending-program-review", "triaged", "needs-more-info"];

export async function getReportsMissingPoc(
  opts: { program?: string; limit?: number } = {}
) {
  const lists = await Promise.all(
    OPEN_STATES.map((state) =>
      h1FetchAllPages("/hackers/me/reports", {
        sort: "-created_at",
        "filter[state][]": state,
        ...(opts.program && { "filter[program][]": assertHandle(opts.program) }),
      })
    )
  );
  const open = lists
    .flat()
    .sort((a, b) => (a.attributes.created_at < b.attributes.created_at ? 1 : -1));
  const checked = open.slice(0, opts.limit ?? 50);

  const me = process.env.H1_USERNAME?.toLowerCase();
  const missing: any[] = [];
  const unreadable: any[] = [];
  const queue = [...checked];
  const worker = async () => {
    for (let r = queue.shift(); r; r = queue.shift()) {
      try {
        const { data } = await h1Fetch(`/hackers/reports/${r.id}`, undefined, {
          skipCache: true,
        });
        const rel = data.relationships ?? {};
        const reporter =
          rel.reporter?.data?.attributes?.username?.toLowerCase();
        const files =
          (rel.attachments?.data ?? []).length +
          (rel.activities?.data ?? [])
            .filter((a: any) => {
              const by =
                a.relationships?.actor?.data?.attributes?.username?.toLowerCase();
              return by && (by === me || by === reporter);
            })
            .reduce(
              (n: number, a: any) =>
                n + (a.relationships?.attachments?.data ?? []).length,
              0
            );
        if (files === 0) {
          missing.push({
            id: r.id,
            title: r.attributes.title,
            state: r.attributes.state,
            program: rel.program?.data?.attributes?.handle ?? null,
            created_at: r.attributes.created_at,
            url: `https://hackerone.com/reports/${r.id}`,
          });
        }
      } catch (err: any) {
        unreadable.push({ id: r.id, error: err.message });
      }
    }
  };
  await Promise.all(Array.from({ length: 5 }, worker));
  missing.sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  return {
    account: process.env.H1_USERNAME,
    open_reports: open.length,
    checked: checked.length,
    not_checked: open.length - checked.length,
    missing_poc: missing,
    unreadable,
  };
}

// ── Reports waiting for a reply ───────────────────────────────────
export async function getReportsNeedingReply(limit = 10) {
  const reports = await searchReports({
    needs_action: true,
    sort: "-last_public_activity_at",
    page_size: limit,
  });
  const me = process.env.H1_USERNAME?.toLowerCase();
  return Promise.all(
    reports.map(async (r) => {
      const activities = await getReportActivities(r.id);
      const last = activities
        .filter(
          (a: any) =>
            a.message &&
            !a.automated_response &&
            a.type !== "activity-nmi-reminder-comment" &&
            a.actor?.toLowerCase() !== me
        )
        .sort((a: any, b: any) => (a.created_at < b.created_at ? 1 : -1))[0];
      return {
        id: r.id,
        title: r.title,
        state: r.state,
        severity: r.severity,
        program: r.program,
        url: `https://hackerone.com/reports/${r.id}`,
        last_message: last
          ? { from: last.actor, date: last.created_at, message: last.message }
          : null,
      };
    })
  );
}

// ── Checks before submitting ──────────────────────────────────────
const TITLE_STOP_WORDS = new Set(
  "a an and any as at by can for from in into is of on or that the to via when with allows allow user users attacker".split(
    " "
  )
);

function titleWords(title: string): Set<string> {
  return new Set(
    title
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((w) => w.length > 1 && !TITLE_STOP_WORDS.has(w))
  );
}

function titleSimilarity(a: string, b: string): number {
  const wa = titleWords(a);
  const wb = titleWords(b);
  const smaller = Math.min(wa.size, wb.size);
  if (smaller < 2) return 0;
  return [...wa].filter((w) => wb.has(w)).length / smaller;
}

function splitUrl(value: string): { host: string; path: string } {
  const bare = value
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  const [, host, path] = bare.match(/^([^/?#]*)([^?#]*)/)!;
  return { host: host.replace(/:\d+$/, ""), path: path.replace(/\/+$/, "") };
}

// 0 = no match; a higher number is a more specific match
function scopeMatch(identifier: string, asset: string): number {
  const target = splitUrl(asset);
  let best = 0;
  for (const entry of identifier.split(/[\s,]+/).filter(Boolean)) {
    const scope = splitUrl(entry);
    const wildcard = scope.host.startsWith("*.");
    const hostMatches = wildcard
      ? target.host.endsWith(scope.host.slice(1))
      : scope.host !== "" && scope.host === target.host;
    const pathMatches =
      scope.path === "" ||
      scope.path === "/*" ||
      target.path === scope.path ||
      target.path.startsWith(`${scope.path.replace(/\/\*$/, "")}/`);
    if (hostMatches && pathMatches) {
      best = Math.max(
        best,
        (wildcard ? 0 : 1000) + scope.host.length + scope.path.length
      );
    }
  }
  return best;
}

export async function presubmitCheck(opts: {
  program_handle: string;
  title: string;
  asset: string;
  endpoint?: string;
  severity_rating?: string;
  weakness_id?: string;
  custom_field_values?: CustomFieldValue[];
  file_paths?: string[];
}) {
  const handle = assertHandle(opts.program_handle);
  const [programRes, scopes, exclusions, customFields, mine] =
    await Promise.all([
      h1Fetch(`/hackers/programs/${handle}`),
      h1FetchAllPages(`/hackers/programs/${handle}/structured_scopes`),
      h1FetchAllPages(`/hackers/programs/${handle}/scope_exclusions`),
      h1FetchAllPages(`/hackers/programs/${handle}/custom_fields`),
      h1FetchAllPages("/hackers/me/reports", {
        sort: "-created_at",
        "filter[program][]": handle,
      }),
    ]);
  const program = (programRes.data ?? programRes).attributes;
  const requirements = program.submission_requirements ?? {};
  const eligibility = program.submission_eligibility ?? {};

  const problems: string[] = [];
  const warnings: string[] = [];

  if (!program.submission_state) {
    // Some private programs come back with an empty status
    warnings.push("HackerOne did not return the program's status; check its page.");
  } else if (program.submission_state !== "open") {
    problems.push(`The program is not open for reports (${program.submission_state}).`);
  }
  if (eligibility.identity_verification_needed) {
    problems.push("The program needs your identity verified first.");
  }
  if (eligibility.trial_reports_exhausted_reason) {
    problems.push(`Trial reports used up: ${eligibility.trial_reports_exhausted_reason}`);
  }
  if (!opts.severity_rating) {
    warnings.push("No severity given; HackerOne rejects reports without one on some programs.");
  }
  const methods: string[] = requirements.severity_calculation_methods ?? [];
  if (methods.length && !methods.includes("manual")) {
    warnings.push(
      `The program scores severity with ${methods.join(", ")}; submit_report can only send a rating.`
    );
  }
  if (requirements.weakness_required && !opts.weakness_id) {
    problems.push("The program requires a weakness (get_program_weaknesses).");
  } else if (!opts.weakness_id) {
    warnings.push("No weakness given. Pick one with get_program_weaknesses and pass it to submit_report.");
  }

  const matches = scopes
    .map((s: any) => ({
      id: s.id,
      ...s.attributes,
      match: scopeMatch(s.attributes.asset_identifier ?? "", opts.asset),
    }))
    .filter((s: any) => s.match > 0)
    .sort((a: any, b: any) => b.match - a.match)
    .map((s: any) => ({
      structured_scope_id: s.id,
      asset_identifier: s.asset_identifier,
      eligible_for_submission: s.eligible_for_submission,
      eligible_for_bounty: s.eligible_for_bounty,
      max_severity: s.max_severity,
      instruction: s.instruction,
    }));
  // The most specific entry decides: an exact host beats a wildcard
  if (matches[0]?.eligible_for_submission === false) {
    problems.push(
      `${opts.asset} is listed as OUT of scope (${matches[0].asset_identifier}).`
    );
  } else if (matches.length === 0) {
    const note = `${opts.asset} is not in the program's asset list; check the policy text.`;
    (requirements.asset_required ? problems : warnings).push(note);
  }

  const given = new Map(
    (opts.custom_field_values ?? []).map((f) => [
      String(f.custom_field_attribute_id),
      f.value,
    ])
  );
  const fields = customFields.map((f: any) => ({
    custom_field_attribute_id: Number(f.id),
    ...f.attributes,
  }));
  for (const f of fields) {
    if (!f.required || given.get(String(f.custom_field_attribute_id))) continue;
    problems.push(
      f.field_type === "Checkbox"
        ? `Required checkbox "${f.label}" (${f.custom_field_attribute_id}): the operator must agree to it.`
        : `Required field "${f.label}" (${f.custom_field_attribute_id}) is missing.`
    );
  }

  problems.push(...(await fileProblems(opts.file_paths ?? [])));
  if (!opts.file_paths?.length) {
    warnings.push(
      "No PoC file given. Every report should carry one (screenshot, video or script): pass it to submit_report in poc_files."
    );
  }

  const endpoint = opts.endpoint?.toLowerCase();
  const possibleDuplicates = mine
    .map((r: any) => {
      const title = r.attributes.title ?? "";
      const text = `${title}\n${r.attributes.vulnerability_information ?? ""}`;
      return {
        id: r.id,
        title,
        state: r.attributes.state,
        created_at: r.attributes.created_at,
        title_match: Math.round(titleSimilarity(opts.title, title) * 100) / 100,
        mentions_endpoint: !!endpoint && text.toLowerCase().includes(endpoint),
        url: `https://hackerone.com/reports/${r.id}`,
      };
    })
    .filter((r) => r.title_match >= 0.5 || r.mentions_endpoint)
    .sort(
      (a, b) =>
        Number(b.mentions_endpoint) - Number(a.mentions_endpoint) ||
        b.title_match - a.title_match
    );
  if (possibleDuplicates.length) {
    warnings.push(
      `${possibleDuplicates.length} of your own reports look similar; compare them first.`
    );
  }
  if (exclusions.length) {
    warnings.push("Read scope_exclusions below: this check does not compare them with the bug.");
  }

  return {
    blocked: problems.length > 0,
    problems,
    warnings,
    program: {
      handle: program.handle,
      submission_state: program.submission_state,
      offers_bounties: program.offers_bounties,
      submission_requirements: requirements,
      submission_eligibility: eligibility,
    },
    matching_assets: matches,
    scope_exclusions: exclusions.map((e: any) => ({
      category: e.attributes.category,
      details: e.attributes.details,
    })),
    custom_fields: fields,
    own_reports_checked: {
      account: process.env.H1_USERNAME,
      reports_on_program: mine.length,
      possible_duplicates: possibleDuplicates,
    },
  };
}
