# HackerOne MCP Server

> **Disclaimer:** This is an unofficial, community-built project. It is not affiliated with, endorsed by, or maintained by HackerOne. "HackerOne" is a trademark of HackerOne, Inc. This project simply integrates with their publicly documented [Hacker API](https://api.hackerone.com/hacker-resources/).

MCP server that gives Claude Code (or any MCP client) full access to your HackerOne reports, programs, earnings, and scope data via the HackerOne API — including submitting reports and responding to triage.

## Setup

### 1. Get your HackerOne API token

Go to **HackerOne > Settings > API Token** and generate one.

### 2. Install and build

```bash
git clone https://github.com/Sicks3c/hackerone-mcp-server.git
cd hackerone-mcp-server
npm install
npm run build
```

### 3. Add to Claude Code

```bash
claude mcp add hackerone \
  -e H1_USERNAME=your-username \
  -e H1_API_TOKEN=your-api-token \
  -s user \
  -- node /path/to/hackerone-mcp-server/dist/index.js
```

Or add manually to `~/.claude.json`:

```json
{
  "mcpServers": {
    "hackerone": {
      "command": "node",
      "args": ["/path/to/hackerone-mcp-server/dist/index.js"],
      "env": {
        "H1_USERNAME": "your-username",
        "H1_API_TOKEN": "your-api-token"
      }
    }
  }
}
```

### 4. Verify

```bash
claude
> /mcp
# You should see "hackerone" listed with 38 tools
```

## Tools

### Read

| Tool | Description |
|------|-------------|
| `search_reports` | Search and filter your reports, newest first, by keyword, program, severity, state, or `needs_action` |
| `get_reports_needing_reply` | Reports waiting for you, with the last message from the program |
| `get_reports_missing_poc` | Your open reports with no file from you, on the report or a comment |
| `presubmit_check` | Before submitting: program open, asset in scope, required fields and files present, exclusions, your own similar reports |
| `triage_context` | Everything for a verdict before submitting: the pre-check, text checks, policy, exclusions and why this program closed your earlier reports |
| `get_report` | Get full report details including CVSS vector, bounty amounts, and attachments |
| `get_report_with_conversation` | Get a report with its triage conversation thread |
| `get_report_activities` | Get activity timeline (comments, state changes, bounties) |
| `list_programs` | List all bug bounty programs you have access to (auto-paginates) |
| `get_program_details` | Get single program info: policy, response times, metrics |
| `get_program_scope` | Get all in-scope assets for a program (auto-paginates) |
| `get_program_weaknesses` | Get accepted CWE/weakness types for a program (auto-paginates) |
| `get_earnings` | Get your bounty earnings history (amounts, dates, programs) |
| `get_hacker_profile` | Get your reputation, signal, impact, and rank |
| `get_balance` | Get your current unpaid bounty balance |
| `analyze_report_patterns` | Analyze your hunting patterns (severity distribution, top programs, weakness types) |
| `search_disclosed_reports` | Search publicly disclosed reports on hacktivity — great for recon and learning |
| `get_notifications` | Your notification feed: triage replies, state changes, bounties |
| `get_invitations` | Private program and pentest invitations |
| `get_payouts` | Payout history |
| `get_bounty_table` | A program's bounty ranges by severity |
| `get_program_scope_exclusions` | What a program excludes |
| `get_program_custom_fields` | Extra fields a program asks for on reports |
| `get_program_policy_versions` | Policy change history |
| `get_program_updates` | Program announcements |
| `list_report_intents` | Your Report Assistant drafts |
| `get_report_intent` | One draft and its state |
| `list_report_intent_attachments` | Files attached to a draft |

### Write

| Tool | Description |
|------|-------------|
| `submit_report` | Submit a complete report in one call: your exact text, severity, weakness, asset and custom fields. `poc_files` are posted as a comment right after, since the API takes no files here. Shows what HackerOne stored, and refuses to file the same title twice in 24 hours |
| `prepare_report_with_files` | Create a draft, upload files to it and wait until it is ready. Does not submit; follow with `submit_report_intent` |
| `add_comment` | Post a public comment on a report (respond to triage). Text only. The API cannot post internal comments; limit 20/hour |
| `add_comment_with_files` | Post one public comment with files (screenshot, video, script) through your signed-in browser. Needs [Interceptor](https://github.com/hacker-valley-media/interceptor) |
| `create_report_intent` | Start a Report Assistant draft (the program must have it enabled) |
| `update_report_intent` | Change a draft's description |
| `delete_report_intent` | Delete a draft |
| `upload_report_intent_attachments` | Upload local files (absolute paths) to a draft |
| `delete_report_intent_attachment` | Remove a file from a draft |
| `submit_report_intent` | Submit a draft in `ready_to_submit` state. This files a real report |

The API has no way to attach files to a direct submission or a comment, or to close a report. Drafts are its only route for files, but HackerOne rewrites a draft's text, picks its severity and asset, and leaves the weakness empty. So `submit_report` is the preferred way: it files the report with your fields, then posts `poc_files` as a comment. A missing PoC file never stops a submission. Comments with files go through `add_comment_with_files`, which drives the website instead of the API. It checks that the browser is signed in as `H1_USERNAME`, stops if the comment box holds an unsent draft, posts once, and reads the report back.

Write requests are not resent after a network error, so a comment or report is never posted twice by a retry. If one fails that way, check the report before trying again.

## Usage Examples

**Submit a report directly:**
```
Submit this SSRF finding to the uber program with critical severity. Here's my writeup: [paste]
```

**Respond to triage:**
```
Add a comment to report #2345678: "Here's the updated PoC with the new endpoint..."
```

**Draft a report matching your style:**
```
Find my resolved critical reports and use the same structure to draft a new report for this SSRF I found.
```

**Learn from triage conversations:**
```
Show me the triage conversation on report #2345678. What questions did they ask?
```

**Research what gets paid:**
```
Search disclosed reports on the uber program for SSRF — what did they pay?
```

**Check program details before hunting:**
```
Show me the uber program details — what are their response times?
```

**Check your stats:**
```
Show my hacker profile — what's my current reputation and signal?
```

**Track earnings:**
```
Show my recent bounty earnings and current balance
```

**Analyze patterns:**
```
Analyze my report patterns — what severity gets resolved most?
```

## How It Works

- Connects to the [HackerOne Hacker API v1](https://api.hackerone.com/hacker-resources/) using your personal API token
- Runs locally over stdio — your credentials never leave your machine
- Supports both read and write operations (submit reports, add comments, manage drafts)
- Auto-paginates programs, scope, and weakness endpoints so nothing gets silently truncated
- Uses server-side API filters where available (program, severity, state) for faster searches
- Built-in retry with exponential backoff for rate limit handling
- 60-second response cache to reduce redundant API calls

## License

MIT
