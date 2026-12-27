// Runs the built server against a local mock. Never talks to HackerOne.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

let api, client, dir, png, calls, routes;

const report = (id, over = {}) => ({
  id: String(id),
  type: "report",
  attributes: {
    title: `Report ${id}`,
    state: "new",
    created_at: "2026-12-01T00:00:00Z",
    vulnerability_information: "",
    ...over,
  },
  relationships: {
    severity: { data: { attributes: { rating: "high" } } },
    program: { data: { attributes: { handle: "acme" } } },
  },
});

const scope = (id, asset_identifier, eligible_for_submission = true) => ({
  id: String(id),
  attributes: { asset_identifier, eligible_for_submission, asset_type: "URL" },
});

const program = (over = {}) => ({
  id: "1",
  type: "program",
  attributes: {
    handle: "acme",
    submission_state: "open",
    submission_requirements: {},
    submission_eligibility: {},
    ...over,
  },
});

const intent = (state, description, over = {}) => ({
  data: {
    id: "77",
    type: "report-intent",
    attributes: { title: "T", state, description, has_failing_jobs: false, ...over },
  },
});

before(async () => {
  dir = await mkdtemp(join(tmpdir(), "h1mcp-"));
  png = join(dir, "poc.png");
  await writeFile(png, "PNGBYTES");
  await writeFile(join(dir, "empty.png"), "");
  api = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const url = new URL(req.url, "http://x");
      const call = {
        method: req.method,
        path: url.pathname,
        query: Object.fromEntries(url.searchParams),
        type: req.headers["content-type"] ?? "",
        body: Buffer.concat(chunks).toString(),
      };
      calls.push(call);
      const route = routes[`${call.method} ${call.path}`];
      const out = typeof route === "function" ? route(call) : route;
      const [status, body] = Array.isArray(out) ? out : out ? [200, out] : [404, { errors: [{ status: 404 }] }];
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    });
  });
  await new Promise((r) => api.listen(0, "127.0.0.1", r));
  client = new Client({ name: "test", version: "1" });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [new URL("../dist/index.js", import.meta.url).pathname],
      env: {
        PATH: process.env.PATH,
        H1_USERNAME: "me",
        H1_API_TOKEN: "test",
        H1_API_BASE: `http://127.0.0.1:${api.address().port}`,
      },
      stderr: "ignore",
    })
  );
});

after(async () => {
  await client?.close();
  api?.close();
  await rm(dir, { recursive: true, force: true });
});

beforeEach(() => {
  calls = [];
  routes = {};
});

async function run(name, args = {}) {
  const res = await client.callTool({ name, arguments: args });
  const text = res.content[0].text;
  return { error: !!res.isError, text, json: res.isError ? null : JSON.parse(text) };
}
const sent = (method) => calls.filter((c) => c.method === method);

test("close_report is gone and the new tools are listed", async () => {
  const names = (await client.listTools()).tools.map((t) => t.name);
  assert.ok(!names.includes("close_report"));
  for (const n of ["get_reports_needing_reply", "presubmit_check", "prepare_report_with_files"])
    assert.ok(names.includes(n), n);
});

test("search_reports asks for the newest first and reads the severity", async () => {
  routes["GET /hackers/me/reports"] = { data: [report(1)] };
  const { json } = await run("search_reports", { program: "acme", severity: "high", page_size: 7 });
  assert.equal(json[0].severity, "high");
  assert.deepEqual(calls[0].query, {
    sort: "-created_at",
    "filter[program][]": "acme",
    "filter[severity][]": "high",
    "page[size]": "7",
    "page[number]": "1",
  });
});

test("search_reports keeps old sort names working and rejects unknown ones", async () => {
  routes["GET /hackers/me/reports"] = { data: [] };
  await run("search_reports", { sort: "reports.created_at" });
  assert.equal(calls[0].query.sort, "created_at");
  assert.ok((await run("search_reports", { sort: "bounty" })).error);
});

test("search_reports finds a keyword on a later page", async () => {
  routes["GET /hackers/me/reports"] = (c) => ({
    data:
      c.query["page[number]"] === "1"
        ? Array.from({ length: 100 }, (_, i) => report(i))
        : [report(500, { title: "SSRF in import" })],
  });
  const { json } = await run("search_reports", { query: "ssrf" });
  assert.deepEqual(json.map((r) => r.id), ["500"]);
});

test("submit_report sends custom fields", async () => {
  routes["POST /hackers/reports"] = { data: { id: "9", attributes: { title: "t" } } };
  await run("submit_report", {
    program_handle: "acme",
    title: "t",
    vulnerability_information: "v",
    custom_field_values: [{ custom_field_attribute_id: 5, value: "Y" }],
  });
  assert.deepEqual(JSON.parse(sent("POST")[0].body).data.attributes.custom_field_values, [
    { custom_field_attribute_id: 5, value: "Y" },
  ]);
});

test("get_reports_needing_reply shows the program's last message, not mine or a bot's", async () => {
  const act = (type, username, message, created_at, automated_response = false) => ({
    id: created_at,
    type,
    attributes: { message, created_at, automated_response },
    relationships: { actor: { data: { type: "user", attributes: { username } } } },
  });
  routes["GET /hackers/me/reports"] = { data: [report(3)] };
  const full = report(3);
  full.relationships.activities = {
    data: [
      act("activity-bug-needs-more-info", "triager", "Need a video", "2026-12-02"),
      act("activity-comment", "me", "ok", "2026-12-03"),
      act("activity-nmi-reminder-comment", "bot", "Reminder", "2026-12-04"),
    ],
  };
  routes["GET /hackers/reports/3"] = { data: full };
  const { json } = await run("get_reports_needing_reply");
  assert.equal(json[0].last_message.message, "Need a video");
  assert.equal(calls[0].query["filter[needs_action]"], "true");
});

function presubmitRoutes({ prog = {}, scopes = [], fields = [], mine = [] } = {}) {
  const base = "GET /hackers/programs/acme";
  routes[base] = program(prog);
  routes[`${base}/structured_scopes`] = { data: scopes };
  routes[`${base}/scope_exclusions`] = { data: [] };
  routes[`${base}/custom_fields`] = { data: fields };
  routes["GET /hackers/me/reports"] = { data: mine };
}
const check = (over) =>
  run("presubmit_check", { program_handle: "acme", title: "IDOR in invoice export", asset: "api.acme.com", severity_rating: "high", ...over });

// h1Fetch caches GETs for a minute, so each case uses its own program handle
async function presubmit(handle, setup, over) {
  presubmitRoutes(setup);
  for (const key of Object.keys(routes)) {
    if (key.includes("/programs/acme")) routes[key.replace("/acme", `/${handle}`)] = routes[key];
  }
  return (await check({ program_handle: handle, ...over })).json;
}

test("presubmit_check passes a clean report", async () => {
  const r = await presubmit("clean", { scopes: [scope(1, "*.acme.com")] });
  assert.equal(r.blocked, false);
  assert.equal(r.matching_assets[0].structured_scope_id, "1");
});

test("presubmit_check: the most specific scope entry decides", async () => {
  const outside = await presubmit("out", { scopes: [scope(1, "*.acme.com"), scope(2, "api.acme.com", false)] });
  assert.match(outside.problems.join(), /OUT of scope/);
  const inside = await presubmit("in", { scopes: [scope(1, "*.acme.com", false), scope(2, "https://api.acme.com")] });
  assert.equal(inside.blocked, false);
});

test("presubmit_check: lookalike hosts and other repositories do not match", async () => {
  const scopes = [scope(1, "*.acme.com"), scope(2, "https://github.com/acme/app")];
  const look = await presubmit("look", { scopes }, { asset: "evilacme.com" });
  assert.equal(look.matching_assets.length, 0);
  const other = await presubmit("repo", { scopes }, { asset: "https://github.com/acme/app-two" });
  assert.equal(other.matching_assets.length, 0);
  const same = await presubmit("repo2", { scopes }, { asset: "https://github.com/acme/app/issues" });
  assert.equal(same.matching_assets[0].structured_scope_id, "2");
});

test("presubmit_check blocks closed programs, missing fields and missing files", async () => {
  const fields = [
    { id: "5", attributes: { label: "Terms", field_type: "Checkbox", required: true } },
    { id: "6", attributes: { label: "IP", field_type: "Text", required: true } },
    { id: "7", attributes: { label: "Path", field_type: "Text", required: false } },
  ];
  const r = await presubmit(
    "bad",
    { prog: { submission_state: "paused" }, scopes: [scope(1, "api.acme.com")], fields },
    { custom_field_values: [{ custom_field_attribute_id: 6, value: "1.1.1.1" }], file_paths: [join(dir, "nope.png")] }
  );
  assert.equal(r.problems.length, 3);
  assert.match(r.problems.join("\n"), /not open[\s\S]*operator must agree[\s\S]*File not found/);
});

test("presubmit_check warns, but does not block, when the status is unknown", async () => {
  const r = await presubmit("unknown", { prog: { submission_state: null }, scopes: [scope(1, "api.acme.com")] });
  assert.equal(r.blocked, false);
  assert.match(r.warnings.join(), /did not return the program's status/);
});

test("presubmit_check finds my similar reports", async () => {
  const mine = [
    report(1, { title: "Stored XSS in profile bio" }),
    report(2, { title: "Invoice export IDOR reads other tenants" }),
    report(3, { title: "Something else", vulnerability_information: "GET /API/v2/invoices" }),
  ];
  const r = await presubmit("dupe", { scopes: [scope(1, "api.acme.com")], mine }, { endpoint: "/api/v2/invoices" });
  assert.deepEqual(r.own_reports_checked.possible_duplicates.map((d) => d.id), ["3", "2"]);
});

const draft = (over = {}) => run("prepare_report_with_files", { program_handle: "acme", title: "T", report: "Body", file_paths: [png], ...over });

test("prepare_report_with_files creates no draft when a file is bad", async () => {
  for (const f of ["poc.png", join(dir, "nope.png"), join(dir, "empty.png"), dir]) {
    const r = await draft({ file_paths: [png, f] });
    assert.ok(r.error, f);
    assert.match(r.text, /No draft was created/);
  }
  assert.equal(calls.length, 0);
});

test("prepare_report_with_files uploads, waits until ready and never submits", async () => {
  let reads = 0;
  routes["POST /hackers/report_intents"] = intent("pending", "");
  routes["POST /hackers/report_intents/77/attachments"] = { data: [] };
  routes["GET /hackers/report_intents/77"] = () => intent(reads++ ? "ready_to_submit" : "pending", "# T\n\nBody");
  routes["GET /hackers/report_intents/77/attachments"] = {
    data: [{ id: "8", type: "attachment", attributes: { file_name: "poc.png", file_size: 8 } }],
  };
  const { json } = await draft();
  assert.equal(json.ready, true);
  assert.equal(json.submitted, false);
  assert.equal(json.text_changed_by_hackerone, false);
  assert.equal(json.files[0].file_name, "poc.png");
  const upload = sent("POST")[1];
  assert.match(upload.type, /^multipart\/form-data; boundary=/);
  assert.match(upload.body, /name="files\[\]"; filename="poc.png"\r\nContent-Type: image\/png\r\n\r\nPNGBYTES/);
  assert.ok(!calls.some((c) => c.path.endsWith("/submit")));
});

test("prepare_report_with_files is not ready when a file is missing from the draft", async () => {
  routes["POST /hackers/report_intents"] = intent("pending", "");
  routes["POST /hackers/report_intents/77/attachments"] = { data: [] };
  routes["GET /hackers/report_intents/77"] = intent("ready_to_submit", "Rewritten");
  routes["GET /hackers/report_intents/77/attachments"] = { data: [] };
  const { json } = await draft();
  assert.equal(json.ready, false);
  assert.equal(json.text_changed_by_hackerone, true);
});

test("prepare_report_with_files stops waiting when HackerOne wants more detail", async () => {
  routes["POST /hackers/report_intents"] = intent("pending", "");
  routes["POST /hackers/report_intents/77/attachments"] = { data: [] };
  routes["GET /hackers/report_intents/77"] = intent("update_required", "# T\n\nBody");
  routes["GET /hackers/report_intents/77/attachments"] = {
    data: [{ id: "8", type: "attachment", attributes: { file_name: "poc.png", file_size: 8 } }],
  };
  const { json } = await draft();
  assert.equal(json.ready, false);
  assert.match(json.next, /wants more detail/);
  assert.equal(calls.filter((c) => c.path === "/hackers/report_intents/77").length, 1);
});

test("prepare_report_with_files names the draft when the upload fails, and tries once", async () => {
  routes["POST /hackers/report_intents"] = intent("pending", "");
  routes["POST /hackers/report_intents/77/attachments"] = [500, { errors: [] }];
  const r = await draft();
  assert.match(r.text, /Draft 77 was created but the upload failed/);
  assert.equal(sent("POST").length, 2);
});

test("search_disclosed_reports filters by program and keyword on the server", async () => {
  routes["GET /hackers/hacktivity"] = { data: [{ id: 1, attributes: { title: "x", cwe: "SSRF", votes: 3 } }] };
  const { json } = await run("search_disclosed_reports", { program: "acme", query: "ssrf" });
  assert.equal(calls[0].query.queryString, "disclosed:true AND team_handle:acme AND (ssrf)");
  assert.equal(json[0].weakness, "SSRF");
});
