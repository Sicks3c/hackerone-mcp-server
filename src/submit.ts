import { basename } from "node:path";
import { addCommentWithFiles } from "./browserComment.js";
import { submitReport } from "./h1client.js";

// Files the report with its own severity, weakness and asset, then posts the
// PoC files on it. Whatever happens to the files, the report stays filed.
export async function submitReportWithPoc(
  opts: Parameters<typeof submitReport>[0] & { poc_comment?: string }
) {
  const { poc_comment, ...report } = opts;
  const filed = await submitReport(report);
  const files = opts.poc_files ?? [];
  if (!files.length || filed.poc.problems) return filed;

  try {
    const { posted, problem, ...comment } = await addCommentWithFiles({
      report_id: String(filed.id),
      message:
        poc_comment?.trim() ||
        `PoC files for this report: ${files.map((f) => basename(f)).join(", ")}`,
      file_paths: files,
    });
    return { ...filed, poc: { attached: !problem, ...comment, ...(problem && { problem }) } };
  } catch (err: any) {
    const unsure = err.message.startsWith("Not confirmed");
    return {
      ...filed,
      poc: {
        ...filed.poc,
        error: err.message,
        ...(unsure && {
          next: `The report is filed. Read report ${filed.id} first: the files may already be on it. Do not submit the report again.`,
        }),
      },
    };
  }
}
