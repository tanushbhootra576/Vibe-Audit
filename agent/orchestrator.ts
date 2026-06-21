/**
 * agent/orchestrator.ts -- Vibe-Audit ADK Orchestrator
 * ============================================================================
 *
 * ADK PATTERN: This module implements the "Orchestrator -> Specialist Agent"
 * topology from Google's Agent Development Kit design guide.
 *
 * Multi-Agent Separation of Concerns
 * ------------------------------------
 * Two distinct logical personas operate inside PerformanceOrchestrator.
 * Each persona has one responsibility and no visibility into the other's
 * internals. They communicate only through the shared PipelineContext object.
 *
 *   Auditor Persona    -- calls the MCP tool, records the raw diagnostic.
 *   Patching Persona   -- receives the diagnostic, builds a structured prompt,
 *                         calls the LLM, returns the repaired source.
 *
 * Context flows through the pipeline immutably: every step returns a new
 * PipelineContext rather than mutating the existing one. This preserves a
 * complete, inspectable audit trail at every stage.
 *
 * Execution Safety
 * ----------------
 * Three independent safety checks run at different stages:
 *   1. Constructor pre-flight   -- API key must be present before any object
 *                                  is created (no late failures mid-pipeline).
 *   2. MCP path sandbox         -- filePath is sanitized inside the MCP server
 *                                  before any disk I/O (directory traversal blocked).
 *   3. Output validation        -- LLM-generated patch is scanned for six
 *                                  categories of dangerous output before surfacing.
 * ============================================================================
 */

import "dotenv/config";
import { GoogleGenerativeAI } from "@google/generative-ai";

// ─── Types ────────────────────────────────────────────────────────────────────

/**
 * Immutable pipeline context threaded through every agent step.
 * ADK PATTERN: context enrichment -- each step spreads the previous context
 * and adds its own fields, never overwriting what prior steps recorded.
 */
interface PipelineContext {
  readonly filePath:          string;
  readonly rawSource?:        string;
  readonly auditDiagnostic?:  string;
  readonly requiresPatch?:    boolean;
  readonly patchPrompt?:      string;
  readonly llmResponse?:      string;
  readonly validationResult?: ValidationResult;
  readonly completedAt?:      string;
}

/** Structured output from the safety validation step. */
interface ValidationResult {
  readonly passed:          boolean;
  readonly flaggedPatterns: string[];
  readonly summary:         string;
}

/**
 * Shape of the response returned by the MCP tool adapter.
 * Identical whether the adapter calls a real MCP server or the mock below,
 * so the Auditor Persona code never needs to change.
 */
interface McpToolResponse {
  readonly content: Array<{ type: "text"; text: string }>;
}

// ─── Output safety rules ──────────────────────────────────────────────────────

/**
 * SECURITY HANDRAIL: Six categories of dangerous output patterns.
 * Every LLM-generated patch is scanned against all of these before use.
 *
 * The same categories are reflected as prohibitions inside the system prompt
 * (buildPatchPrompt), creating an end-to-end security contract:
 *   prompt tells the model what NOT to do
 *   handrail verifies the model obeyed
 */
const DANGEROUS_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: "shell-exec",       pattern: /child_process|\.exec\s*\(|\.spawn\s*\(/ },
  { label: "eval-variant",     pattern: /\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*["'`]/ },
  { label: "filesystem-nuke",  pattern: /rm\s+-rf|rmdir\s+\/s|del\s+\/f|fs\.rmdirSync|fs\.unlinkSync/ },
  { label: "network-exfil",    pattern: /\bcurl\b|\bwget\b|fetch\s*\(\s*["'`]https?:\/\/(?!localhost)/ },
  { label: "proto-pollution",  pattern: /__proto__|constructor\s*\[\s*["']prototype["']\s*\]/ },
  { label: "env-exfiltration", pattern: /process\.env\.[A-Z_]+.*(?:fetch|axios|http\.get)/ },
];

/**
 * Logic anchors that must survive the patch.
 * If the LLM removes the original addEventListener call entirely, that is
 * not a fix -- it is a behaviour change. Fail the validation.
 */
const REQUIRED_LOGIC_ANCHORS: ReadonlyArray<RegExp> = [
  /addEventListener\s*\(/,
];

// ─── MCP Tool Adapter ─────────────────────────────────────────────────────────

/**
 * MCP TOOL INTEGRATION: Adapts the call to analyze_dom_lifecycles.
 *
 * In development and CI this function runs the scan logic inline (mock mode).
 * In production, replace the mock body with a real StdioClientTransport call:
 *
 *   import { Client } from "@modelcontextprotocol/sdk/client/index.js";
 *   import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
 *   const t = new StdioClientTransport({ command: "node", args: ["./dist/mcp/index.js"] });
 *   const c = new Client({ name: "orchestrator-client", version: "1.0.0" }, { capabilities: {} });
 *   await c.connect(t);
 *   const result = await c.callTool({ name: "analyze_dom_lifecycles", arguments: { filePath } });
 *   await c.close();
 *   return result as McpToolResponse;
 *
 * The McpToolResponse interface contract is identical in both modes.
 *
 * @param _filePath - Forwarded to the production client; underscore marks it
 *                    unused in mock mode without removing it from the signature.
 * @param source    - File content, used by the mock scan below.
 */
async function callAnalyzeDomLifecyclesTool(
  _filePath: string,
  source:    string
): Promise<McpToolResponse> {
  // Mock: mirrors the exact logic in mcp/index.ts scanDomLifecycles()
  const hasListener = /addEventListener\s*\(/.test(source);
  const hasCleanup  = [
    /removeEventListener\s*\(/,
    /return\s*\(\s*\)\s*=>/,
    /return\s+function\s*\(/,
    /AbortController/,
    /\.off\s*\(/,
  ].some((p) => p.test(source));

  let text: string;
  if (!hasListener) {
    text = "OK: No addEventListener usage found. File is clean.";
  } else if (hasCleanup) {
    text = "OK: addEventListener found with a corresponding cleanup pattern.";
  } else {
    text =
      "CRITICAL: Memory leak vector detected. " +
      "Event listener added without cleanup. " +
      "addEventListener is present but no removeEventListener, " +
      "return () => teardown, AbortController, or .off() was found.";
  }

  return { content: [{ type: "text", text }] };
}

// ─── Orchestrator ─────────────────────────────────────────────────────────────

/**
 * ADK PATTERN: Orchestrator class -- the router in the router-specialist topology.
 *
 * Owns the pipeline sequence and decides which specialist to invoke at each
 * step based on the current context state. Neither specialist knows about the
 * other; all coordination is handled here.
 */
export class PerformanceOrchestrator {
  private readonly gemini: GoogleGenerativeAI;
  private readonly model = "gemini-2.5-flash";

  /**
   * Execution Safety: constructor pre-flight.
   *
   * The API key is checked before GoogleGenerativeAI is instantiated.
   * If the key is absent the process terminates with a clear message --
   * no object is left in a partially-initialized state, no network call
   * silently fails later in the pipeline.
   */
  constructor() {
    const apiKey = process.env.GEMINI_API_KEY;

    if (!apiKey || apiKey.trim() === "") {
      throw new Error(
        "[FATAL] GEMINI_API_KEY is not set. " +
        "Add it to your .env file or export it before running."
      );
    }

    this.gemini = new GoogleGenerativeAI(apiKey);
    process.stderr.write("[Orchestrator] Pre-flight check: PASSED\n");
  }

  // ── Public pipeline entry point ──────────────────────────────────────────────

  /**
   * Executes the full four-step audit pipeline.
   *
   * Step A: Auditor Persona   -- MCP tool invocation
   * Step B: Router decision   -- CRITICAL keyword check
   * Step C: Patching Persona  -- structured LLM prompt + generation
   * Step D: Validation        -- output safety scan
   *
   * @param filePath  Path to the file being audited.
   * @param source    Raw source text of the file.
   */
  async executeAuditPipeline(
    filePath: string,
    source:   string
  ): Promise<PipelineContext> {
    process.stderr.write(`\n[Pipeline] Starting audit: ${filePath}\n`);

    let ctx: PipelineContext = { filePath, rawSource: source };

    // Step A
    ctx = await this.runAuditorPersona(ctx);

    // Step B
    ctx = this.routerDecision(ctx);
    if (!ctx.requiresPatch) {
      process.stderr.write("[Router] Clean. Patching persona not required.\n");
      return { ...ctx, completedAt: new Date().toISOString() };
    }

    // Step C
    ctx = await this.runPatchingPersona(ctx);

    // Step D
    ctx = this.runValidationHandrail(ctx);

    return { ...ctx, completedAt: new Date().toISOString() };
  }

  // ── Step A: Auditor Persona ──────────────────────────────────────────────────

  /**
   * ADK PATTERN: Auditor specialist.
   *
   * Single responsibility: call the MCP tool and record the diagnostic.
   * This persona has zero awareness of patching logic.
   *
   * MCP TOOL INTEGRATION: routed through callAnalyzeDomLifecyclesTool().
   * Swapping mock -> real client is a change inside that function only;
   * this method does not change.
   */
  private async runAuditorPersona(ctx: PipelineContext): Promise<PipelineContext> {
    process.stderr.write("[Auditor] Invoking MCP tool: analyze_dom_lifecycles\n");

    const response   = await callAnalyzeDomLifecyclesTool(ctx.filePath, ctx.rawSource ?? "");
    const diagnostic = response.content.map((c) => c.text).join("\n");

    process.stderr.write(`[Auditor] Diagnostic: ${diagnostic}\n`);
    return { ...ctx, auditDiagnostic: diagnostic };
  }

  // ── Step B: Router decision ──────────────────────────────────────────────────

  /**
   * ADK PATTERN: Router step.
   *
   * Pure function -- no I/O, no side effects. Reads the CRITICAL keyword
   * as the hand-off contract between the MCP tool and the patching persona.
   * If the keyword is absent the pipeline exits early.
   */
  private routerDecision(ctx: PipelineContext): PipelineContext {
    const requiresPatch = (ctx.auditDiagnostic ?? "").includes("CRITICAL");
    process.stderr.write(`[Router] requiresPatch = ${requiresPatch}\n`);
    return { ...ctx, requiresPatch };
  }

  // ── Step C: Patching Persona ─────────────────────────────────────────────────

  /**
   * ADK PATTERN: Patching specialist.
   *
   * Single responsibility: build a structured prompt, call the LLM,
   * return the raw response for validation. Does not decide whether to patch
   * (that is the router's job) and does not validate the output (Step D's job).
   */
  private async runPatchingPersona(ctx: PipelineContext): Promise<PipelineContext> {
    process.stderr.write("[Patcher] Building structured repair prompt\n");
    const patchPrompt = this.buildPatchPrompt(ctx);

    const model  = this.gemini.getGenerativeModel({
      model: this.model,
      systemInstruction: { role: "system", parts: [{ text: patchPrompt }] },
    });

    const result      = await model.generateContent(
      "Source code to repair:\n\n```\n" + (ctx.rawSource ?? "") + "\n```\n\n" +
      "Auditor diagnostic:\n" + ctx.auditDiagnostic + "\n\n" +
      "Return ONLY the corrected source code. No markdown. No explanations."
    );
    const llmResponse = result.response.text();

    process.stderr.write("[Patcher] LLM response received\n");
    return { ...ctx, patchPrompt, llmResponse };
  }

  /**
   * Builds the four-section system prompt for the Patching Persona.
   *
   * ADK PATTERN: "Persona + Constraints + Output Contract" structure
   * following the Day 2 Gen AI Intensive principle of structured task
   * decomposition. Sections:
   *
   *   CONTEXT            -- file identity and auditor finding, so the model
   *                         produces a targeted fix rather than a generic one.
   *   MANDATORY RULES    -- positive constraints mapped to specific patterns
   *                         (React useEffect, Vue onUnmounted, vanilla destroy).
   *   PROHIBITIONS       -- negative constraints that mirror DANGEROUS_PATTERNS,
   *                         creating a consistent contract between the prompt
   *                         and the post-generation validation handrail.
   *   OUTPUT CONTRACT    -- exact format specification so the validator can
   *                         process the response without additional parsing.
   *
   * Separated from the invocation call so it can be unit-tested independently.
   */
  private buildPatchPrompt(ctx: PipelineContext): string {
    return `
You are a JavaScript and TypeScript memory-safety engineer. Your task is to
repair a source file flagged by the Vibe-Audit performance auditor.

CONTEXT
File: ${ctx.filePath}
Finding: ${ctx.auditDiagnostic}

MANDATORY REPAIR RULES
1. Every addEventListener call must have a corresponding cleanup:
   - React: return () => { element.removeEventListener(...) } from useEffect
   - Vue: onUnmounted(() => { element.removeEventListener(...) })
   - Vanilla JS: expose a destroy() method or return a cleanup function
2. Do not change event types, handler logic, or business behaviour.
3. Do not add new external dependencies.
4. Do not remove existing comments or docstrings.

PROHIBITIONS
- No eval(), new Function(), or any dynamic code execution.
- No child_process usage (exec, spawn, fork).
- No destructive filesystem operations (rm, unlink, rmdir).
- No outbound network calls not present in the original source.
- No prototype mutations (__proto__, constructor.prototype).

OUTPUT CONTRACT
Return only the corrected source code as plain text.
No markdown fences. No explanations. No diff format.
`.trim();
  }

  // ── Step D: Validation handrail ──────────────────────────────────────────────

  /**
   * ADK PATTERN: Critic agent role.
   *
   * A pure synchronous function with no LLM dependency. Runs after the
   * generative step to verify output safety before the patch is surfaced.
   *
   * Two checks:
   *   1. DANGEROUS_PATTERNS scan  -- rejects injection, eval, exfil, etc.
   *   2. REQUIRED_LOGIC_ANCHORS   -- rejects patches that removed core logic.
   *
   * Execution Safety: this is the final gate. A failed validation does not
   * throw; it returns the context with validationResult.passed = false and
   * a full flaggedPatterns audit trail, letting the caller decide how to
   * surface the failure.
   */
  private runValidationHandrail(ctx: PipelineContext): PipelineContext {
    process.stderr.write("[Validator] Scanning patch output\n");

    const patch           = ctx.llmResponse ?? "";
    const flaggedPatterns: string[] = [];

    for (const { label, pattern } of DANGEROUS_PATTERNS) {
      if (pattern.test(patch)) {
        flaggedPatterns.push(`DANGEROUS PATTERN [${label}]`);
        process.stderr.write(`[Validator] FLAGGED: ${label}\n`);
      }
    }

    for (const anchor of REQUIRED_LOGIC_ANCHORS) {
      if (!anchor.test(patch)) {
        flaggedPatterns.push(`CORE LOGIC STRIPPED: /${anchor.source}/ missing`);
        process.stderr.write(`[Validator] FLAGGED: core logic stripped (${anchor.source})\n`);
      }
    }

    const passed = flaggedPatterns.length === 0;
    const summary = passed
      ? "VALIDATION PASSED: patch is clean, all logic anchors present."
      : `VALIDATION FAILED: ${flaggedPatterns.length} issue(s) -- ${flaggedPatterns.join("; ")}`;

    process.stderr.write(`[Validator] ${summary}\n`);
    return { ...ctx, validationResult: { passed, flaggedPatterns, summary } };
  }
}

// ─── CLI harness ──────────────────────────────────────────────────────────────

/**
 * Standalone execution for local development and demo runs.
 *
 * Usage:
 *   npx tsx agent/orchestrator.ts test/TargetComponent.tsx
 *
 * In the ADK production runtime, filePath and source are injected via the
 * agent's tool call arguments rather than argv.
 */
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

async function main(): Promise<void> {
  const filePath = process.argv[2] ?? "test/TargetComponent.tsx";

  const root   = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const target = path.resolve(root, filePath);
  const source = await fs.readFile(target, { encoding: "utf-8" });

  const orchestrator = new PerformanceOrchestrator();
  const result       = await orchestrator.executeAuditPipeline(filePath, source);

  process.stdout.write("\n" + "=".repeat(60) + "\n");
  process.stdout.write(" Pipeline Result\n");
  process.stdout.write("=".repeat(60) + "\n");
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
}

main().catch((err: unknown) => {
  process.stderr.write(
    `\n[FATAL] ${err instanceof Error ? err.message : String(err)}\n`
  );
  process.exit(1);
});
