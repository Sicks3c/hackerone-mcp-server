#!/usr/bin/env node
// Stands in for the `interceptor` CLI in the tests. State lives in $FAKE_BROWSER.
import { readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";

const file = process.env.FAKE_BROWSER;
const b = JSON.parse(readFileSync(file, "utf8"));
const args = process.argv.slice(2);
const context = args[args.indexOf("--context") + 1];
const step = (s) => {
  b.steps.push(s);
  writeFileSync(file, JSON.stringify(b));
};
const value = (v) => console.log(`H1MCP<${Buffer.from(JSON.stringify(v)).toString("base64")}>`);
const names = b.names ?? [];

if (args[0] === "contexts") console.log(JSON.stringify(Object.keys(b.users)));
else if (args[0] === "query") console.log('{"elements":[{"ref":"e1"},{"ref":"e2"}]}');
else if (args[0] === "upload") {
  if (b.failUpload) {
    console.error("no such input");
    process.exit(1);
  }
  b.names = [...names, basename(args[2])];
  step(`upload ${basename(args[2])} ${context}`);
} else if (args[0] === "act") {
  b.text = b.mangle ? args[2].slice(1) : args[2];
  step(`act ${args[2]}`);
} else if (args[0] === "eval") {
  const name = args[1].match(/h1mcp:(\w+)/)[1];
  if (name === "user") value(b.users[context]);
  else if (name === "post") {
    step("post");
    value(true);
  } else
    value({
      box: true,
      path: "/reports/5",
      loading: false,
      text: b.text ?? "",
      kind: b.kind ?? "Add comment",
      form: names.map((n, i) => `F${i}: ${n}`).join("\n"),
      uploaded: names.length,
      button: true,
      disabled: !b.text,
    });
} else if (args.includes("close")) step("group close");
