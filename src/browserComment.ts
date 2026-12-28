// Posts a comment WITH files. The hacker API cannot do that, so this drives the
// operator's signed-in browser through the `interceptor` CLI.
import { execFile } from "child_process";
import { stat } from "fs/promises";
import { basename } from "path";
import { assertId, fileProblems, getRawActivities } from "./h1client.js";

// These two are only changed by the tests
const WEB = process.env.H1_WEB_BASE ?? "https://hackerone.com";
const BIN = process.env.INTERCEPTOR_BIN ?? "interceptor";

const MAX_BYTES = 100 * 1024 * 1024; // interceptor's limit per file
const BOX = 'form.report-reply-form textarea[name="comment[message]"]';
const inFlight = new Set<string>();

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const same = (a: string, b: string) =>
  a.replace(/\r\n/g, "\n").trim() === b.replace(/\r\n/g, "\n").trim();

function interceptor(args: string[], timeout = 45_000): Promise<string> {
  const PATH = `${process.env.PATH ?? ""}:/usr/local/bin:/opt/homebrew/bin`;
  return new Promise((resolve, reject) => {
    execFile(
      BIN,
      args,
      { timeout, maxBuffer: 20 * 1024 * 1024, env: { ...process.env, PATH } },
      (err: any, stdout, stderr) => {
        if (err?.code === "ENOENT") {
          reject(new Error("the `interceptor` command is not installed"));
        } else if (err) {
          const why = `${stderr || stdout || err.message}`.trim().slice(0, 300);
          reject(new Error(`interceptor ${args[0]}: ${why}`));
        } else resolve(stdout);
      }
    );
  });
}

// One tab group per report, so nothing the operator has open is touched
class Page {
  constructor(private flags: string[], private group: string) {}

  cmd(args: string[], timeout?: number) {
    return interceptor([...args, ...this.flags, "--group", this.group], timeout);
  }

  // `name` only labels the script. The value comes back between markers.
  async eval(name: string, body: string): Promise<any> {
    const code = `/*h1mcp:${name}*/(async()=>{const v=await (async()=>{${body}})();return 'H1MCP<'+btoa(unescape(encodeURIComponent(JSON.stringify(v))))+'>'})()`;
    const out = await this.cmd(["eval", code, "--main", "--no-reload"]);
    const hit = out.match(/H1MCP<([A-Za-z0-9+/=]*)>/);
    if (!hit) throw new Error(`could not read the page (${name})`);
    return JSON.parse(Buffer.from(hit[1], "base64").toString("utf8"));
  }

  state() {
    return this.eval(
      "state",
      `const t=document.querySelector(${JSON.stringify(BOX)});if(!t)return{box:false};
       const f=t.closest('form');const b=[...f.querySelectorAll('button')].find(x=>x.innerText.trim()==='Post comment');
       return{box:true,path:location.pathname,loading:f.innerText.includes('Fetching draft'),text:t.value,
       kind:(f.querySelector('.dropdown-button')||{}).innerText||'',form:f.innerText,
       uploaded:(f.innerText.match(/F\\d+: /g)||[]).length,button:!!b,disabled:!b||b.disabled}`
    );
  }

  user(): Promise<string | null> {
    return this.eval(
      "user",
      `const c=document.querySelector('meta[name=csrf-token]');
       const r=await fetch('/graphql',{method:'POST',headers:{'content-type':'application/json','x-csrf-token':c?c.content:''},body:JSON.stringify({query:'{me{username}}'})});
       const j=await r.json();return j&&j.data&&j.data.me?j.data.me.username:null`
    );
  }

  async ref(css: string): Promise<string> {
    const refs = [...(await this.cmd(["query", css])).matchAll(/"(e\d+)"/g)];
    if (!refs.length) throw new Error(`not on the page: ${css}`);
    return refs[refs.length - 1][1];
  }

  async until(test: (s: any) => boolean, ms: number): Promise<any> {
    const end = Date.now() + ms;
    let s = await this.state();
    while (!test(s) && Date.now() < end) {
      await sleep(1000);
      s = await this.state();
    }
    return s;
  }

  async close() {
    try {
      await interceptor([...this.flags, "group", "close", this.group], 15_000);
    } catch {
      // the tab stays open; nothing else depends on it
    }
  }
}

// The browser profile that is signed in as the account this server uses
async function openSignedIn(reportId: string): Promise<Page> {
  const me = process.env.H1_USERNAME ?? "";
  const group = `h1-files-${reportId}-${process.pid}`;
  const fixed = process.env.INTERCEPTOR_CONTEXT;
  const listed = (await interceptor(["contexts", "--json"])).match(/\[[\s\S]*\]/);
  const contexts: string[] = fixed
    ? [fixed]
    : (JSON.parse(listed?.[0] ?? "[]") as string[]).filter(
        (c) => !c.startsWith("cdp:")
      );
  if (!contexts.length) throw new Error("no browser is connected to interceptor");

  const seen: string[] = [];
  for (const context of contexts) {
    const page = new Page(["--context", context], group);
    try {
      await page.cmd(["open", `${WEB}/reports/${reportId}`, "--text-only"]);
      const user = await page.user();
      if (user?.toLowerCase() === me.toLowerCase()) return page;
      seen.push(user ?? "signed out");
    } catch (err: any) {
      seen.push(err.message);
    }
    await page.close();
  }
  throw new Error(
    `no connected browser is signed in to HackerOne as ${me} (found: ${seen.join("; ")})`
  );
}

const filesOf = (a: any): any[] => a?.relationships?.attachments?.data ?? [];

export async function addCommentWithFiles(opts: {
  report_id: string;
  message: string;
  file_paths: string[];
}) {
  const id = assertId(opts.report_id, "report_id");
  const message = opts.message.trim();
  const files = opts.file_paths;
  const names = files.map((f) => basename(f));
  const mine = (a: any) => same(a.attributes?.message ?? "", message);

  const problems = await fileProblems(files);
  if (!message) problems.push("The comment text is empty");
  if (new Set(names).size !== names.length) {
    problems.push("Two files have the same name; rename one");
  }
  if (!problems.length) {
    for (const f of files) {
      if ((await stat(f)).size > MAX_BYTES) problems.push(`Over 100 MB: ${f}`);
    }
  }
  if (inFlight.has(id)) problems.push(`A comment on ${id} is still being posted`);
  if (problems.length) throw new Error(`Nothing was posted. ${problems.join("; ")}`);

  inFlight.add(id);
  let page: Page | undefined;
  let clicked = false;
  try {
    // Makes a retry safe after a timeout
    const before = (await getRawActivities(id)).filter(mine);
    if (before.length) {
      throw new Error(
        `this exact text is already on the report (comment ${before[0].id}, ${filesOf(before[0]).length} files). To add files to it, post a short new comment, e.g. "PoC files for this report."`
      );
    }

    page = await openSignedIn(id);
    let s = await page.until((x) => x.box && !x.loading, 20_000);
    if (!s.box || s.loading) throw new Error("the comment box did not load");
    if (s.path !== `/reports/${id}`) throw new Error(`the browser is on ${s.path}`);
    if (s.kind.trim() !== "Add comment") {
      throw new Error(`the box is set to "${s.kind.trim()}", not "Add comment"`);
    }
    if (s.text.trim() || s.uploaded) {
      throw new Error("the comment box already holds an unsent draft; send or clear it on the website first");
    }

    for (const [i, file] of files.entries()) {
      // HackerOne has two hidden inputs; the last one is the attachment list
      const input = await page.ref("input.dz-hidden-input");
      await page.cmd(["upload", input, file], 180_000);
      s = await page.until((x) => x.uploaded > i && x.form.includes(names[i]), 120_000);
      if (s.uploaded !== i + 1 || !s.form.includes(names[i])) {
        throw new Error(`${names[i]} did not finish uploading`);
      }
    }

    await page.cmd(["act", await page.ref(BOX), message, "--no-read"]);
    s = await page.until((x) => same(x.text, message) && !x.disabled, 10_000);
    if (!same(s.text, message)) throw new Error("the text in the box is not the text given");
    if (s.disabled) throw new Error('"Post comment" is not clickable');
    if (s.uploaded !== files.length) {
      throw new Error(`${s.uploaded} of ${files.length} files are in the box`);
    }

    clicked = true;
    await page.eval(
      "post",
      `const f=document.querySelector(${JSON.stringify(BOX)}).closest('form');
       [...f.querySelectorAll('button')].find(x=>x.innerText.trim()==='Post comment').click();return true`
    );

    for (let i = 0; i < 10; i++) {
      await sleep(2000);
      const posted = (await getRawActivities(id)).find(mine);
      if (!posted) continue;
      const got = filesOf(posted).map((f: any) => f.attributes?.file_name);
      const missing = names.length - got.length;
      return {
        posted: true,
        report_id: id,
        comment_id: posted.id,
        files: got,
        ...(missing > 0 && {
          problem: `Only ${got.length} of ${names.length} files are on the comment. Tell the operator.`,
        }),
        url: `https://hackerone.com/reports/${id}#activity-${posted.id}`,
      };
    }
    throw new Error("the comment did not show up on the report");
  } catch (err: any) {
    throw new Error(
      clicked
        ? `Not confirmed: "Post comment" was clicked, then ${err.message}. Read the report before trying again.`
        : `Nothing was posted: ${err.message}. If this keeps failing, give the operator the text and the file paths to post by hand.`
    );
  } finally {
    await page?.close();
    inFlight.delete(id);
  }
}
