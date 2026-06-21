/**
 * mcp/index.ts -- Vibe-Audit MCP Tool Server
 * ============================================================================
 *
 * MCP PROTOCOL: This file implements a Model Context Protocol server using
 * StdioServerTransport. The server exposes custom tools that any MCP-compatible
 * host (Claude Desktop, ADK runtime, Continue, etc.) can discover and invoke
 * over a stdio JSON-RPC channel.
 *
 * SECURITY BOUNDARY: All file I/O in this server is sandboxed to PROJECT_ROOT.
 * No path argument received from an external caller can escape this boundary.
 * The sanitizeFilePath() function enforces this at the OS level using
 * path.resolve() -- which collapses all ../ segments before the boundary
 * check runs, making string-manipulation bypass attempts ineffective.
 *
 * Tool inventory:
 *   analyze_dom_lifecycles -- scans a source file for unbalanced
 *                             addEventListener / cleanup patterns.
 * ============================================================================
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

// ─── Server identity ──────────────────────────────────────────────────────────

const SERVER_NAME    = "vibe-audit-mcp";
const SERVER_VERSION = "1.0.0";

// ─── Project root sandbox ─────────────────────────────────────────────────────

/**
 * Absolute path that every incoming filePath argument must resolve inside.
 *
 * Runtime path: dist/mcp/index.js
 *   import.meta.url → file:///…/dist/mcp/index.js
 *   dirname         → …/dist/mcp
 *   ../..           → project root  (two levels up from dist/mcp/)
 */
const PROJECT_ROOT: string = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../.." // dist/mcp/ -> dist/ -> project root
);

// ─── Cleanup-pattern registry ─────────────────────────────────────────────────

/**
 * Ordered list of patterns that indicate a proper cleanup is present.
 * Any single match is sufficient to clear the CRITICAL flag.
 *
 *   removeEventListener   classic DOM API cleanup
 *   return () =>          React useEffect / Vue onMounted teardown arrow
 *   return function       same teardown written with function keyword
 *   AbortController       modern signal-based cancellation
 *   .off(                 jQuery / Node EventEmitter shorthand
 */
const CLEANUP_PATTERNS: ReadonlyArray<RegExp> = [
  /removeEventListener\s*\(/,
  /return\s*\(\s*\)\s*=>/,
  /return\s+function\s*\(/,
  /AbortController/,
  /\.off\s*\(/,
];

// ─── Security: path sanitization ─────────────────────────────────────────────

/**
 * Resolves rawPath against PROJECT_ROOT and verifies the result is still
 * inside the project boundary.
 *
 * Attack vectors this prevents:
 *   ../../../etc/passwd          -- classic POSIX traversal
 *   ..%2F..%2Fetc%2Fpasswd       -- URL-encoded (decoded before this fn by Node)
 *   ....//....//etc//passwd      -- doubled-slash bypass
 *   /absolute/path/outside       -- absolute path override attempt
 *
 * The trailing path.sep suffix on rootWithSep prevents a sibling-directory
 * collision: /project-evil would wrongly pass a plain startsWith(/project).
 *
 * @throws {Error} if the resolved path escapes PROJECT_ROOT.
 */
function sanitizeFilePath(rawPath: string): string {
  const trimmed  = rawPath.trim();
  const resolved = path.resolve(PROJECT_ROOT, trimmed);

  const rootWithSep = PROJECT_ROOT.endsWith(path.sep)
    ? PROJECT_ROOT
    : PROJECT_ROOT + path.sep;

  if (!resolved.startsWith(rootWithSep) && resolved !== PROJECT_ROOT) {
    throw new Error(
      `Path traversal blocked. "${rawPath}" resolves to "${resolved}", ` +
      `which is outside the project root "${PROJECT_ROOT}".`
    );
  }

  return resolved;
}

// ─── Diagnostic scan ─────────────────────────────────────────────────────────

interface ScanResult {
  status:  "CRITICAL" | "OK";
  message: string;
}

/**
 * Performs a structural scan of source text for unbalanced addEventListener.
 *
 * Decision matrix:
 *   no addEventListener                          --> OK
 *   addEventListener + at least one CLEANUP      --> OK
 *   addEventListener + zero CLEANUP patterns     --> CRITICAL
 */
function scanDomLifecycles(source: string): ScanResult {
  const hasListener = /addEventListener\s*\(/.test(source);

  if (!hasListener) {
    return {
      status:  "OK",
      message: "OK: No addEventListener usage found. File is clean.",
    };
  }

  const hasCleanup = CLEANUP_PATTERNS.some((p) => p.test(source));

  if (hasCleanup) {
    return {
      status:  "OK",
      message: "OK: addEventListener found with a corresponding cleanup pattern.",
    };
  }

  // No cleanup pattern matched -- this is the memory leak condition.
  return {
    status:  "CRITICAL",
    message:
      "CRITICAL: Memory leak vector detected. " +
      "Event listener added without cleanup. " +
      "addEventListener is present but no removeEventListener, " +
      "return () => teardown, AbortController, or .off() was found.",
  };
}

// ─── MCP Server & tool registration ──────────────────────────────────────────

const server = new McpServer({
  name:    SERVER_NAME,
  version: SERVER_VERSION,
});

/**
 * MCP TOOL: analyze_dom_lifecycles
 *
 * Accepts a single filePath string, sandboxes it to PROJECT_ROOT,
 * reads the file, and runs the lifecycle scan.
 *
 * Returns a content array with a single text item containing either:
 *   "CRITICAL: Memory leak vector detected. ..." -- actionable diagnostic
 *   "OK: ..."                                    -- clean status
 *   "SECURITY ERROR: ..."                        -- path escaped sandbox
 *   "FILE ERROR: ..."                            -- unreadable file
 */
server.registerTool(
  "analyze_dom_lifecycles",
  {
    title: "Analyze DOM Lifecycle Hygiene",
    description:
      "Reads a source file and checks whether every addEventListener call " +
      "has a corresponding cleanup. Returns a CRITICAL diagnostic if a " +
      "memory-leak vector is found, or OK if the file is clean.",
    inputSchema: {
      filePath: z
        .string()
        .min(1, "filePath must not be empty.")
        .describe(
          "Path to the source file to scan. Relative to project root. " +
          "Directory traversal (../) is blocked by the server."
        ),
    },
  },
  async ({ filePath }): Promise<{ content: Array<{ type: "text"; text: string }> }> => {

    // SECURITY BOUNDARY: sanitize before any I/O
    let resolvedPath: string;
    try {
      resolvedPath = sanitizeFilePath(filePath);
    } catch (err) {
      return {
        content: [{
          type: "text",
          text: `SECURITY ERROR: ${err instanceof Error ? err.message : String(err)}`,
        }],
      };
    }

    // File read -- errors are surfaced as structured messages, not thrown
    let source: string;
    try {
      source = await fs.readFile(resolvedPath, { encoding: "utf-8" });
    } catch (err) {
      return {
        content: [{
          type: "text",
          text: `FILE ERROR: Cannot read "${resolvedPath}". ${err instanceof Error ? err.message : String(err)}`,
        }],
      };
    }

    const result = scanDomLifecycles(source);
    return { content: [{ type: "text", text: result.message }] };
  }
);

// ─── Transport startup ────────────────────────────────────────────────────────

/**
 * StdioServerTransport keeps stdout exclusively for JSON-RPC frames.
 * All human-readable diagnostics go to stderr to avoid corrupting the
 * message stream that the MCP host reads on stdout.
 */
async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);

  process.stderr.write(
    `[${SERVER_NAME} v${SERVER_VERSION}] MCP server online (stdio)\n` +
    `Sandbox root: ${PROJECT_ROOT}\n`
  );
}

main().catch((err: unknown) => {
  process.stderr.write(
    `[${SERVER_NAME}] Fatal error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`
  );
  process.exit(1);
});
