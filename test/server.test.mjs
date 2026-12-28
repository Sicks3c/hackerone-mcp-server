// Runs the built server against a local mock. Never talks to HackerOne.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readFileSync } from "node:fs";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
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
        INTERCEPTOR_BIN: new URL("./fake-interceptor.mjs", import.meta.url).pathname,
        FAKE_BROWSER: join(dir, "browser.json"),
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
  for (const n of ["get_reports_needing_reply", "presubmit_check", "prepare_report_with_files", "add_comment_with_files", "get_reports_missing_poc"])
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

test("presubmit_check warns, but does not block, when there is no PoC file", async () => {
  const setup = { scopes: [scope(1, "api.acme.com")] };
  const without = await presubmit("nopoc", setup);
  assert.equal(without.blocked, false);
  assert.match(without.warnings.join(), /No PoC file given/);
  const withFile = await presubmit("poc", setup, { file_paths: [png] });
  assert.doesNotMatch(withFile.warnings.join(), /No PoC file/);
});

test("submit_report files the report without a PoC, or with a bad path, and says what to do next", async () => {
  routes["POST /hackers/reports"] = { data: { id: "9", attributes: { title: "t" } } };
  const base = { program_handle: "acme", title: "t", vulnerability_information: "v" };
  const plain = (await run("submit_report", base)).json;
  assert.equal(plain.id, "9");
  assert.match(plain.poc.next, /report 9 with add_comment_with_files/);
  const bad = (await run("submit_report", { ...base, poc_files: ["/nope.png"] })).json;
  assert.equal(bad.id, "9");
  assert.match(bad.poc.problems.join(), /File not found/);
  assert.doesNotMatch(sent("POST")[1].body, /nope\.png/);
});

const browser = (over = {}) =>
  writeFile(join(dir, "browser.json"), JSON.stringify({ users: { ctx1: "me" }, steps: [], ...over }));

const filed = (over = {}) => ({
  data: {
    id: "5",
    attributes: { title: "t" },
    relationships: {
      severity: { data: { attributes: { rating: "medium", cvss_vector_string: null } } },
      weakness: { data: { attributes: { name: "IDOR" } } },
      structured_scope: { data: { attributes: { asset_identifier: "api.acme.com" } } },
      ...over,
    },
  },
});
const full = {
  program_handle: "acme", title: "t", vulnerability_information: "1. one\n\n2. two", impact: "i",
  severity_rating: "medium", weakness_id: "55", structured_scope_id: "261",
};

test("submit_report sends severity, weakness and asset, then posts the PoC files itself", async () => {
  await browser();
  routes["POST /hackers/reports"] = { data: { id: "5", attributes: { title: "t" } } };
  routes["GET /hackers/reports/5"] = () =>
    readFileSync(join(dir, "browser.json"), "utf8").includes('"post"')
      ? { data: { ...filed().data, relationships: { ...filed().data.relationships, activities: { data: [comment(1, "me", "see files", ["poc.png"])] } } } }
      : filed();
  const out = (await run("submit_report", { ...full, poc_files: [png], poc_comment: "see files" })).json;
  const attrs = JSON.parse(sent("POST")[0].body).data.attributes;
  assert.deepEqual(
    [attrs.severity_rating, attrs.weakness_id, attrs.structured_scope_id, attrs.vulnerability_information],
    ["medium", 55, 261, full.vulnerability_information]
  );
  assert.deepEqual(out.filed_as.missing, []);
  assert.equal(out.poc.attached, true);
  assert.deepEqual(out.poc.files, ["poc.png"]);
  assert.equal(sent("POST").length, 1);
});

test("submit_report stays filed when the files cannot be posted, and says which fields are empty", async () => {
  await browser({ users: { ctx: "someone-else" } });
  routes["POST /hackers/reports"] = { data: { id: "5", attributes: { title: "t" } } };
  routes["GET /hackers/reports/5"] = filed({ weakness: undefined });
  const res = await run("submit_report", { ...full, poc_files: [png] });
  assert.equal(res.error, false);
  assert.equal(res.json.id, "5");
  assert.deepEqual(res.json.filed_as.missing, ["weakness"]);
  assert.equal(res.json.poc.attached, false);
  assert.match(res.json.poc.error, /^Nothing was posted/);
  assert.match(res.json.poc.next, /Do not submit the report again/);
});

test("submit_report does not file the same title twice in a day", async () => {
  routes["POST /hackers/reports"] = { data: { id: "5", attributes: { title: "t" } } };
  const mine = (created_at) => ({ data: [report(4, { title: "t", created_at })] });
  routes["GET /hackers/me/reports"] = mine(new Date().toISOString());
  const again = await run("submit_report", full);
  assert.equal(again.error, true);
  assert.match(again.text, /Not filed.*\(4\)/);
  assert.equal(sent("POST").length, 0);
  routes["GET /hackers/me/reports"] = mine("2020-01-01T00:00:00Z");
  assert.equal((await run("submit_report", full)).error, false);
  routes["GET /hackers/me/reports"] = [500, { errors: [] }];
  assert.equal((await run("submit_report", full)).error, false);
});

test("submit_report_intent finds the filed report and shows what HackerOne stored", async () => {
  routes["GET /hackers/report_intents/77"] = intent("ready_to_submit", "d");
  routes["POST /hackers/report_intents/77/submit"] = intent("submitted", "");
  routes["GET /hackers/report_intents/77/attachments"] = { data: [{ id: "8", type: "attachment", attributes: {} }] };
  routes["GET /hackers/me/reports"] = { data: [report(5, { title: "T", created_at: new Date().toISOString() })] };
  routes["GET /hackers/reports/5"] = filed({ weakness: undefined, attachments: { data: [{}, {}] } });
  const out = (await run("submit_report_intent", { report_intent_id: "77" })).json;
  assert.equal(out.report_id, "5");
  assert.equal(out.filed_as.files_on_report, 2);
  assert.deepEqual(out.filed_as.missing, ["weakness"]);
});

test("submit_report_intent always submits, and reminds only when the draft has no files", async () => {
  routes["POST /hackers/report_intents/77/submit"] = intent("submitted", "");
  routes["GET /hackers/report_intents/77/attachments"] = { data: [] };
  assert.match((await run("submit_report_intent", { report_intent_id: "77" })).json.poc.next, /add_comment_with_files/);
  routes["GET /hackers/report_intents/77/attachments"] = { data: [{ id: "8", type: "attachment", attributes: {} }] };
  assert.equal((await run("submit_report_intent", { report_intent_id: "77" })).json.poc, undefined);
  routes["GET /hackers/report_intents/77/attachments"] = [500, { errors: [] }];
  assert.equal((await run("submit_report_intent", { report_intent_id: "77" })).error, false);
  assert.equal(sent("POST").length, 3);
});

const comment = (id, username, message, files = []) => ({
  id: String(id),
  type: "activity-comment",
  attributes: { message, created_at: "2026-12-02" },
  relationships: {
    actor: { data: { type: "user", attributes: { username } } },
    attachments: { data: files.map((file_name) => ({ attributes: { file_name } })) },
  },
});

test("get_reports_missing_poc counts my files on the report or a comment, not the program's", async () => {
  const mine = [1, 2, 3, 4].map((n) => report(n));
  routes["GET /hackers/me/reports"] = (c) => ({ data: c.query["filter[state][]"] === "new" ? mine : [] });
  const full = (n, activities, attachments = []) => {
    const r = report(n);
    r.relationships.activities = { data: activities };
    r.relationships.attachments = { data: attachments };
    routes[`GET /hackers/reports/${n}`] = { data: r };
  };
  full(1, [], [{ attributes: { file_name: "a.png" } }]);
  full(2, [comment(1, "me", "x", ["a.mp4"])]);
  full(3, [comment(1, "me", "text only")]);
  full(4, [comment(1, "triager", "see this", ["b.png"])]);
  const { json } = await run("get_reports_missing_poc");
  assert.equal(json.open_reports, 4);
  assert.deepEqual(json.missing_poc.map((r) => r.id).sort(), ["3", "4"]);
});

// The browser is played by fake-interceptor.mjs; it logs each step to a file
async function post(browser = {}, over = {}, activities = []) {
  const file = join(dir, "browser.json");
  await writeFile(file, JSON.stringify({ users: { ctx1: "me" }, steps: [], ...browser }));
  let reads = 0;
  routes["GET /hackers/reports/5"] = () => {
    const r = report(5);
    const extra = reads++ && !browser.lost ? [comment(50, "me", "Proof\n\nattached", browser.posted ?? ["poc.png"])] : [];
    r.relationships.activities = { data: [...activities, ...extra] };
    return { data: r };
  };
  const res = await run("add_comment_with_files", { report_id: "5", message: "Proof\n\nattached", file_paths: [png], ...over });
  return { ...res, steps: JSON.parse(await readFile(file, "utf8")).steps };
}

test("add_comment_with_files uploads, types, posts once and reads it back", async () => {
  const r = await post({ users: { ctx0: "someone-else", "cdp:app": "me", ctx1: "me" } });
  assert.equal(r.json.comment_id, "50");
  assert.deepEqual(r.json.files, ["poc.png"]);
  assert.deepEqual(
    r.steps.filter((s) => /upload|act|post/.test(s)),
    ["upload poc.png ctx1", "act Proof\n\nattached", "post"]
  );
  assert.equal(r.steps.at(-1), "group close");
});

test("add_comment_with_files says so when a file is missing from the posted comment", async () => {
  assert.match((await post({ posted: [] })).json.problem, /Only 0 of 1 files/);
});

test("add_comment_with_files posts nothing when something is off", async () => {
  const cases = [
    [{ users: { ctx1: "someone-else" } }, {}, /no connected browser is signed in to HackerOne as me/],
    [{ users: { ctx1: null } }, {}, /signed out/],
    [{ users: {} }, {}, /no browser is connected/],
    [{ text: "my unsent words" }, {}, /unsent draft/],
    [{ kind: "Close report" }, {}, /set to "Close report"/],
    [{ failUpload: true }, {}, /interceptor upload/],
    [{ mangle: true }, {}, /not the text given/],
    [{}, { file_paths: [join(dir, "nope.png")] }, /File not found/],
    [{}, { message: "  " }, /text is empty/],
    [{}, { file_paths: [png, png] }, /same name/],
  ];
  for (const [browser, over, why] of cases) {
    const r = await post(browser, over);
    assert.ok(r.error, String(why));
    assert.match(r.text, /Nothing was posted/);
    assert.match(r.text, why);
    assert.ok(!r.steps.includes("post"), String(why));
  }
});

test("add_comment_with_files never posts the same text twice", async () => {
  const r = await post({}, {}, [comment(40, "me", "Proof\r\n\r\nattached")]);
  assert.match(r.text, /already on the report \(comment 40, 0 files\)/);
  assert.deepEqual(r.steps, []);
});

test("add_comment_with_files does not claim success when the comment never shows up", { timeout: 60000 }, async () => {
  const r = await post({ lost: true });
  assert.match(r.text, /Not confirmed[\s\S]*Read the report before trying again/);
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

test("prepare_report_with_files keeps waiting after a failed step, since such drafts still become ready", async () => {
  let reads = 0;
  routes["POST /hackers/report_intents"] = intent("pending", "");
  routes["POST /hackers/report_intents/77/attachments"] = { data: [] };
  const failed = { has_failing_jobs: true, job_status_by_type: { determine_asset: "failed" } };
  routes["GET /hackers/report_intents/77"] = () => intent(reads++ ? "ready_to_submit" : "pending", "# T\n\nBody", failed);
  routes["GET /hackers/report_intents/77/attachments"] = {
    data: [{ id: "8", type: "attachment", attributes: { file_name: "poc.png", file_size: 8 } }],
  };
  assert.equal((await draft()).json.ready, true);
});

test("prepare_report_with_files gives the direct route when the program takes no drafts", async () => {
  routes["POST /hackers/report_intents"] = [403, { errors: [{ status: 403 }] }];
  const r = await draft();
  assert.ok(r.error);
  assert.match(r.text, /submit_report with the same files in poc_files/);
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

const goodReport = `## Summary
A member reads any customer's invoice.

## Steps to Reproduce
1. Sign in as account A.
2. Send the request:

\`\`\`
GET /api/v2/invoices/42 HTTP/1.1
Host: api.acme.com
\`\`\`

3. The response holds account B's invoice.

## Impact
A member of one tenant reads the invoices of every other tenant.`;

function closedReport(id, state, by, message) {
  const r = report(id);
  r.attributes.state = state;
  const full = structuredClone(r);
  full.relationships.activities = {
    data: [
      {
        id: `${id}1`,
        type: `activity-bug-${state}`,
        attributes: { message, created_at: "2026-12-02" },
        relationships: { actor: { data: { type: "user", attributes: { username: by } } } },
      },
    ],
  };
  routes[`GET /hackers/reports/${id}`] = { data: full };
  return r;
}

async function triage(handle, setup, over) {
  presubmitRoutes(setup);
  for (const key of Object.keys(routes)) {
    if (key.includes("/programs/acme")) routes[key.replace("/acme", `/${handle}`)] = routes[key];
  }
  return run("triage_context", {
    program_handle: handle,
    title: "IDOR in invoice export",
    asset: "api.acme.com",
    severity_rating: "high",
    weakness_id: "1",
    report: goodReport,
    ...over,
  });
}

test("triage_context passes a clean text and reports why earlier ones were closed", async () => {
  const mine = [
    closedReport(71, "informative", "triager", "This is expected behavior."),
    closedReport(72, "not-applicable", "me", "Closed by mistake"),
    closedReport(73, "resolved", "triager", "Fixed"),
  ];
  const { json } = await triage("tri1", { prog: { policy: "No rate limiting." }, scopes: [scope(1, "*.acme.com")], mine });
  assert.equal(json.hard_checks.result, "PASSED");
  assert.deepEqual(json.hard_checks.text, []);
  assert.equal(json.policy, "No rate limiting.");
  assert.equal(json.our_history.accepted, 1);
  // A report I closed myself is no sign of how the program judges
  assert.deepEqual(json.our_history.rejected_with_reason.map((r) => [r.id, r.why]), [
    ["71", "This is expected behavior."],
  ]);
  assert.equal(sent("POST").length, 0);
});

test("triage_context takes the reason from the comment before an empty closing, not from a reminder", async () => {
  const r = closedReport(74, "informative", "triager", ".");
  const acts = routes["GET /hackers/reports/74"].data.relationships.activities.data;
  const say = (type, message, created_at) =>
    acts.push({ id: created_at, type, attributes: { message, created_at }, relationships: { actor: { data: { type: "user", attributes: { username: "triager" } } } } });
  say("activity-comment", "Members may read this setting by design.", "2026-11-30");
  say("activity-nmi-reminder-comment", "Just a quick reminder: we need more information.", "2026-12-01");
  const { json } = await triage("tri7", { scopes: [scope(1, "*.acme.com")], mine: [r] });
  assert.equal(json.our_history.rejected_with_reason[0].why, "Members may read this setting by design.");
});

test("triage_context flags broken text and a blocked program", async () => {
  const bad = "1. Open TODO\n1. Click\n1. Done\nCookie: session=" + "a".repeat(60) + "\nThis could lead to account takeover.";
  const text = await triage("tri2", { scopes: [scope(1, "*.acme.com")] }, { report: bad });
  assert.equal(text.json.hard_checks.result, "NEEDS FIXES");
  assert.deepEqual(text.json.hard_checks.text.map((t) => t.check).sort(), [
    "no_impact", "no_request", "no_steps", "numbering", "placeholder", "secret", "theoretical_language",
  ]);
  const closed = await triage("tri3", { prog: { submission_state: "paused" } });
  assert.equal(closed.json.hard_checks.result, "BLOCKED");
});

test("triage_context reads the text of a draft", async () => {
  routes["GET /hackers/report_intents/9"] = {
    data: { id: "9", type: "report-intent", attributes: { title: "Draft title", description: goodReport } },
  };
  const { json } = await triage("tri4", { scopes: [scope(1, "*.acme.com")] }, { title: undefined, report: undefined, report_intent_id: "9" });
  assert.equal(json.report.title, "Draft title");
  assert.equal(json.report.text, goodReport);
  const separate = await triage("tri6", {}, { report: goodReport.split("## Impact")[0], impact: "Reads other tenants' invoices." });
  assert.ok(!separate.json.hard_checks.text.some((t) => t.check === "no_impact"));
  const none = await triage("tri5", {}, { report: undefined });
  assert.ok(none.isError ?? none.text?.startsWith("Error"));
});
