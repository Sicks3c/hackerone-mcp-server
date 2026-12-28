import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { addCommentWithFiles } from "./browserComment.js";
import {
  createReportIntent,
  deleteReportIntent,
  deleteReportIntentAttachment,
  getInvitations,
  getNotifications,
  getPayouts,
  getProgramResource,
  getReportIntent,
  getReportsMissingPoc,
  getReportsNeedingReply,
  listReportIntentAttachments,
  listReportIntents,
  prepareReportWithFiles,
  presubmitCheck,
  submitReportIntent,
  updateReportIntent,
  uploadReportIntentAttachments,
  type ProgramResource,
} from "./h1client.js";
import { triageContext } from "./triage.js";

async function reply(work: () => Promise<unknown>) {
  try {
    const result = await work();
    return {
      content: [
        { type: "text" as const, text: JSON.stringify(result, null, 2) },
      ],
    };
  } catch (err: any) {
    return {
      content: [{ type: "text" as const, text: `Error: ${err.message}` }],
      isError: true,
    };
  }
}

const pageNumber = z.number().int().min(1).optional().describe("Page number");
const pageSize = z
  .number()
  .int()
  .min(1)
  .max(100)
  .optional()
  .describe("Results per page (max 100)");
const customFieldValues = z.array(
  z.object({
    custom_field_attribute_id: z.number().int(),
    value: z.string().optional(),
  })
);
const intentId = z.string().describe("Report intent ID");

export function registerExtraTools(server: McpServer): void {
  // ── Account ─────────────────────────────────────────────────────
  server.tool(
    "get_notifications",
    "List your HackerOne notifications (triage replies, state changes, bounties), with report ID, title and state. Read-only.",
    {
      unread: z.boolean().optional().describe("true = only unread"),
      created_after: z
        .string()
        .optional()
        .describe("ISO 8601 time, e.g. 2026-12-01T00:00:00Z"),
      page_number: pageNumber,
      page_size: z
        .number()
        .int()
        .min(1)
        .max(25)
        .optional()
        .describe("Results per page (max 25)"),
    },
    async (args) => reply(() => getNotifications(args))
  );

  server.tool(
    "get_invitations",
    "List your program and pentest invitations. Read-only: does not accept or reject them.",
    {
      type: z.enum(["program", "pentest"]).optional(),
      state: z
        .enum(["open", "accepted", "rejected", "cancelled", "expired"])
        .optional(),
      program: z.string().optional().describe("Program handle"),
      page_number: pageNumber,
      page_size: pageSize,
    },
    async (args) => reply(() => getInvitations(args))
  );

  server.tool(
    "get_payouts",
    "List your HackerOne payouts.",
    { page_number: pageNumber, page_size: pageSize },
    async (args) => reply(() => getPayouts(args))
  );

  server.tool(
    "get_reports_needing_reply",
    "List your reports that are waiting for you (e.g. needs more info), with the last message from the program or triage. Read-only.",
    {
      limit: z
        .number()
        .int()
        .min(1)
        .max(25)
        .optional()
        .describe("Max reports (default 10)"),
    },
    async ({ limit }) => reply(() => getReportsNeedingReply(limit))
  );

  server.tool(
    "get_reports_missing_poc",
    "List your open reports that have no file from you, neither on the report nor on a comment. Read-only. Post the PoC on them with add_comment_with_files.",
    {
      program: z.string().optional().describe("Program handle"),
      limit: z
        .number()
        .int()
        .min(1)
        .max(200)
        .optional()
        .describe("Newest open reports to check (default 50)"),
    },
    async (args) => reply(() => getReportsMissingPoc(args))
  );

  server.tool(
    "add_comment_with_files",
    "Post ONE PUBLIC comment with files (PoC screenshot, video, script) on an existing report. The API cannot do this, so it uses the operator's signed-in browser through Interceptor. Only with the operator's yes on this text and these files, checked for secrets and other people's data. It checks the account, uploads, posts once and reads the report back. If the call times out, read the report before trying again. Max 100 MB per file.",
    {
      report_id: z.string().describe("The HackerOne report ID"),
      message: z.string().describe("Comment text (supports markdown)"),
      file_paths: z
        .array(z.string())
        .min(1)
        .describe("Absolute paths of the files to attach"),
    },
    async (args) => reply(() => addCommentWithFiles(args))
  );

  server.tool(
    "presubmit_check",
    "Run before submitting. Checks that the program is open, the asset is in scope, required fields and files are there, and lists the program's exclusions and your own similar reports. Read-only. It only sees reports of the configured account and does not judge the bug itself; triage_context gives what a verdict needs.",
    {
      program_handle: z.string().describe("Program handle"),
      title: z.string().describe("Title of the report you plan to submit"),
      asset: z.string().describe("Affected host, URL or app ID"),
      endpoint: z
        .string()
        .optional()
        .describe("Affected path, e.g. /api/v2/invoices; finds your own reports that mention it"),
      severity_rating: z
        .enum(["none", "low", "medium", "high", "critical"])
        .optional(),
      weakness_id: z.string().optional(),
      custom_field_values: customFieldValues.optional(),
      file_paths: z
        .array(z.string())
        .optional()
        .describe("Absolute paths of files you plan to attach"),
    },
    async (args) => reply(() => presubmitCheck(args))
  );

  server.tool(
    "triage_context",
    "Get everything needed for a verdict on a report before it is submitted: presubmit_check, mechanical checks on the text, the program's policy and exclusions, HackerOne's core ineligible list, and how this program closed your earlier reports, with its reasons. Pass the text, or the report_intent_id of a draft. Read-only. It does not judge the bug: give the result to a reader that did not write the report, with the h1-triage skill, for SUBMIT / NEEDS FIXES / DO NOT SUBMIT. That verdict is advice and never blocks a submission.",
    {
      program_handle: z.string().describe("Program handle"),
      asset: z.string().describe("Affected host, URL or app ID"),
      title: z.string().optional().describe("Report title; not needed with report_intent_id"),
      report: z
        .string()
        .optional()
        .describe("Full report in markdown; not needed with report_intent_id"),
      impact: z.string().optional().describe("Impact text, when it is not in the report"),
      report_intent_id: z.string().optional().describe("ID of a draft to check instead of a text"),
      endpoint: z
        .string()
        .optional()
        .describe("Affected path; finds your own reports that mention it"),
      severity_rating: z.enum(["none", "low", "medium", "high", "critical"]).optional(),
      weakness_id: z.string().optional(),
      file_paths: z.array(z.string()).optional().describe("Absolute paths of the PoC files"),
    },
    async (args) => reply(() => triageContext(args))
  );

  // ── Program details ─────────────────────────────────────────────
  const programTools: [string, ProgramResource, string][] = [
    ["get_bounty_table", "bounty_table", "Get a program's bounty table (payout per severity)."],
    ["get_program_scope_exclusions", "scope_exclusions", "Get a program's scope exclusions (what it will not accept)."],
    ["get_program_custom_fields", "custom_fields", "Get the custom report fields a program asks for on submission."],
    ["get_program_policy_versions", "policy_versions", "Get the history of a program's policy."],
    ["get_program_updates", "updates", "Get a program's published updates/announcements."],
  ];
  for (const [name, resource, description] of programTools) {
    server.tool(
      name,
      description,
      {
        handle: z.string().describe("Program handle (e.g. 'uber')"),
        page_number: pageNumber,
        page_size: pageSize,
      },
      async ({ handle, ...page }) =>
        reply(() => getProgramResource(handle, resource, page))
    );
  }

  // ── Report intents (Report Assistant drafts) ────────────────────
  server.tool(
    "prepare_report_with_files",
    "Prepare a report that has attachments: creates a draft, uploads the files and waits until HackerOne has processed it. Does NOT submit. Show the operator the returned title, description and files, then call submit_report_intent only after their yes. Use it only when the files must be inside the report itself: HackerOne picks the severity and asset of a draft, leaves the weakness empty and often rewrites the text, and none of that can be set here. submit_report keeps all of it. Needs Report Assistant on the program. The files leave this machine.",
    {
      program_handle: z.string().describe("Program handle"),
      title: z.string().describe("Report title"),
      report: z
        .string()
        .describe("Full report in markdown, impact included"),
      file_paths: z
        .array(z.string())
        .min(1)
        .describe("Absolute paths of the files to attach"),
      wait_seconds: z
        .number()
        .int()
        .min(0)
        .max(180)
        .optional()
        .describe("How long to wait for the draft to be ready (default 60)"),
    },
    async (args) => reply(() => prepareReportWithFiles(args))
  );

  server.tool(
    "list_report_intents",
    "List your report intents (draft reports for HackerOne's Report Assistant) and their state.",
    { page_number: pageNumber, page_size: pageSize },
    async (args) => reply(() => listReportIntents(args))
  );

  server.tool(
    "get_report_intent",
    "Get one report intent: state, generated title/description and job status.",
    { report_intent_id: intentId },
    async ({ report_intent_id }) =>
      reply(() => getReportIntent(report_intent_id))
  );

  server.tool(
    "list_report_intent_attachments",
    "List the files attached to a report intent.",
    { report_intent_id: intentId },
    async ({ report_intent_id }) =>
      reply(() => listReportIntentAttachments(report_intent_id))
  );

  server.tool(
    "create_report_intent",
    "Create a draft report intent on a program (the program must have Report Assistant enabled). Does not submit.",
    {
      program_handle: z.string().describe("Program handle"),
      description: z.string().describe("Full description of the finding"),
    },
    async ({ program_handle, description }) =>
      reply(() => createReportIntent(program_handle, description))
  );

  server.tool(
    "update_report_intent",
    "Replace the description of a report intent. Does not submit.",
    {
      report_intent_id: intentId,
      description: z.string().describe("New description"),
    },
    async ({ report_intent_id, description }) =>
      reply(() => updateReportIntent(report_intent_id, description))
  );

  server.tool(
    "delete_report_intent",
    "Delete a report intent. Cannot be undone.",
    { report_intent_id: intentId },
    async ({ report_intent_id }) =>
      reply(() => deleteReportIntent(report_intent_id))
  );

  server.tool(
    "upload_report_intent_attachments",
    "Upload local files (PoC video, screenshots) to a report intent that is not yet submitted. The files leave this machine.",
    {
      report_intent_id: intentId,
      file_paths: z
        .array(z.string())
        .min(1)
        .describe("Absolute paths of the files to upload"),
    },
    async ({ report_intent_id, file_paths }) =>
      reply(() => uploadReportIntentAttachments(report_intent_id, file_paths))
  );

  server.tool(
    "delete_report_intent_attachment",
    "Remove one attachment from a report intent.",
    {
      report_intent_id: intentId,
      attachment_id: z.string().describe("Attachment ID"),
    },
    async ({ report_intent_id, attachment_id }) =>
      reply(() =>
        deleteReportIntentAttachment(report_intent_id, attachment_id)
      )
  );

  server.tool(
    "submit_report_intent",
    "SUBMIT a report intent to the program as a real report (state must be ready_to_submit). Irreversible: only with the operator's yes for this named report. filed_as shows the severity, weakness, asset and number of files HackerOne stored.",
    { report_intent_id: intentId },
    async ({ report_intent_id }) =>
      reply(() => submitReportIntent(report_intent_id))
  );
}
