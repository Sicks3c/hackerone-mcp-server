import {
  assertHandle,
  getRawActivities,
  getReportIntent,
  h1Fetch,
  h1FetchAllPages,
  presubmitCheck,
} from "./h1client.js";

// HackerOne's platform-wide list, shortened:
// https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings
const CORE_INELIGIBLE = [
  "Unlikely user interaction or circumstances: end-of-life browsers, broken link hijacking, tabnabbing, content spoofing or text injection, physical access to a device, self-XSS or self-DoS",
  "No demonstrated impact: clickjacking or CSRF without a sensitive action, permissive CORS, version or banner disclosure, stack traces, CSV injection, open redirects",
  "Hardening and best practices: TLS configuration, no certificate pinning or jailbreak detection, cookie flags, CSP opinions, SPF/DKIM/DMARC, most rate limiting issues",
  "Hazardous testing: DoS, social engineering, spamming users or admins, physical attacks",
];

const ACCEPTED = ["resolved", "triaged", "retesting"];
const REJECTED = ["informative", "not-applicable"];
const MAX_REASONS = 12;

export type TextCheck = { check: string; level: "fix" | "look"; detail: string };

const quote = (s: string) => s.replace(/\s+/g, " ").trim().slice(0, 140);

/** Mechanical checks on the report text. They never judge the bug. */
export function checkReportText(title: string, report: string): TextCheck[] {
  const found: TextCheck[] = [];
  const add = (check: string, level: TextCheck["level"], detail: string) =>
    found.push({ check, level, detail });
  const prose = report.replace(/```[\s\S]*?(```|$)/g, "\n");

  if (title.length > 150) {
    add("title_too_long", "fix", `${title.length} characters; embedded forms refuse more than 150.`);
  }
  const all = `${title}\n${report}`;
  const todo = all.match(/\b(TODO|TBD|FIXME|lorem ipsum)\b/);
  if (todo) add("placeholder", "fix", `Unfinished text: "${quote(todo[0])}"`);
  // Often meant for the triager ("[your cookie]"), so only worth a look
  const blank = all.match(/\[(insert|add|your|paste)[^\]\n]{0,60}\](?!\()/i);
  if (blank) add("placeholder", "look", `Left to fill in: "${quote(blank[0])}"`);

  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(report)) {
    add("secret", "fix", "The text contains a private key.");
  }
  if (/\beyJ[\w-]{15,}\.[\w-]{15,}\.[\w-]{15,}/.test(report)) {
    add("secret", "fix", "The text contains a full JWT. Shorten it unless the token itself is the finding.");
  }
  if (/^\s*(cookie|authorization):\s*(?=\S{40,})(?![^\n]*(redact|<|\.\.\.|…|\*{3}))/im.test(report)) {
    add("secret", "fix", "A Cookie or Authorization header is written out in full. Redact it.");
  }

  const numbers = [...prose.matchAll(/^ {0,3}(\d+)[.)] /gm)].map((m) => Number(m[1]));
  if (numbers.length >= 3 && numbers.every((n) => n === 1)) {
    add("numbering", "fix", "Every step is numbered 1.");
  }
  if (!/steps|reproduc|proof of concept|\bpoc\b/i.test(report)) {
    add("no_steps", "fix", "No steps to reproduce or proof of concept section.");
  }
  if (!/\bimpact\b/i.test(report)) add("no_impact", "fix", "No impact section.");
  if (
    !/\b(GET|POST|PUT|PATCH|DELETE|OPTIONS)\s+(\/|https?:)|\bcurl\b|\bfetch\(|\badb\b|```/.test(report)
  ) {
    add("no_request", "look", "No request, command or code block a triager can replay.");
  }

  const theory = prose.match(
    /[^.\n]*\b(could (potentially|lead|allow|be chained)|may (allow|lead)|might (allow|lead|be possible)|potentially (allow|lead|expos)\w*)\b[^.\n]*/i
  );
  if (theory) add("theoretical_language", "look", `Claim that is not shown: "${quote(theory[0])}"`);

  const words = prose.split(/\s+/).filter(Boolean).length;
  if (words > 900) add("long", "look", `${words} words outside code blocks; aim for 600.`);
  return found;
}

/** How this program closed the account's earlier reports, newest first. */
async function ownHistory(handle: string) {
  const mine = await h1FetchAllPages("/hackers/me/reports", {
    sort: "-created_at",
    "filter[program][]": handle,
  });
  const count = (states: string[]) =>
    mine.filter((r: any) => states.includes(r.attributes.state)).length;
  const rejected = mine.filter((r: any) => REJECTED.includes(r.attributes.state));

  const me = process.env.H1_USERNAME?.toLowerCase();
  const reasons: any[] = [];
  let unreadable = 0;
  const queue = rejected.slice(0, MAX_REASONS).entries();
  const worker = async () => {
    for (const [i, r] of queue) {
      try {
        const by = (a: any) =>
          a.relationships?.actor?.data?.attributes?.username?.toLowerCase();
        const messages = (await getRawActivities(String(r.id)))
          .filter(
            (a: any) =>
              a.attributes?.message &&
              !a.attributes.automated_response &&
              !a.type.includes("reminder")
          )
          .sort((a: any, b: any) => (a.attributes.created_at < b.attributes.created_at ? 1 : -1));
        const closing = messages.find((a: any) =>
          REJECTED.some((s) => a.type === `activity-bug-${s}`)
        );
        // Withdrawn by us: says nothing about how the program judges
        if (closing && by(closing) === me) continue;
        // Some are closed with just "."; the comment before it has the reason
        const useful = (a: any) => a && a.attributes.message.trim().length > 20;
        const last = useful(closing)
          ? closing
          : (messages.find((a: any) => by(a) !== me && useful(a)) ?? closing);
        reasons[i] = {
          id: r.id,
          title: r.attributes.title,
          state: r.attributes.state,
          why: last ? last.attributes.message.replace(/\s+/g, " ").trim().slice(0, 500) : null,
        };
      } catch {
        unreadable++;
      }
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);

  return {
    account: process.env.H1_USERNAME,
    reports: mine.length,
    accepted: count(ACCEPTED),
    rejected: rejected.length,
    duplicate: count(["duplicate"]),
    accepted_titles: mine
      .filter((r: any) => ACCEPTED.includes(r.attributes.state))
      .slice(0, 10)
      .map((r: any) => r.attributes.title),
    rejected_with_reason: reasons.filter(Boolean),
    ...(unreadable && { unreadable }),
  };
}

export async function triageContext(opts: {
  program_handle: string;
  asset: string;
  title?: string;
  report?: string;
  impact?: string;
  report_intent_id?: string;
  endpoint?: string;
  severity_rating?: string;
  weakness_id?: string;
  file_paths?: string[];
}) {
  const handle = assertHandle(opts.program_handle);
  let { title, report } = opts;
  if (opts.report_intent_id) {
    const draft: any = await getReportIntent(opts.report_intent_id);
    title = draft.title ?? title;
    report = draft.description ?? report;
  }
  if (!title || !report) {
    throw new Error("Pass title and report, or the report_intent_id of a draft that has both.");
  }
  // submit_report takes the impact as a field of its own
  const full = opts.impact ? `${report}\n\n## Impact\n${opts.impact}` : report;

  // First, so that the other two reuse its cached answers
  const presubmit = await presubmitCheck({ ...opts, title });
  const [programRes, history] = await Promise.all([
    h1Fetch(`/hackers/programs/${handle}`),
    ownHistory(handle),
  ]);
  const text = checkReportText(title, full);
  const fixes = text.filter((t) => t.level === "fix");

  return {
    hard_checks: {
      result: presubmit.blocked ? "BLOCKED" : fixes.length ? "NEEDS FIXES" : "PASSED",
      problems: presubmit.problems,
      warnings: presubmit.warnings,
      text,
    },
    next: "These checks do not judge the bug. Give this result and the report to a reader that did not write it, with the h1-triage skill, for the verdict: SUBMIT, NEEDS FIXES or DO NOT SUBMIT. The verdict is advice; the operator decides.",
    report: { title, ...(opts.report_intent_id && { text: report }) },
    program: presubmit.program,
    matching_assets: presubmit.matching_assets,
    policy: (programRes.data ?? programRes).attributes?.policy ?? null,
    scope_exclusions: presubmit.scope_exclusions,
    core_ineligible: CORE_INELIGIBLE,
    our_history: history,
    possible_duplicates: presubmit.own_reports_checked.possible_duplicates,
  };
}
