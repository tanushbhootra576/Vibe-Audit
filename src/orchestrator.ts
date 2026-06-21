/**
 * ============================================================================
 * orchestrator.ts — Vibe-Audit Performance Orchestrator
 * ============================================================================
 *
 * ADK PATTERN: This module implements the "Orchestrator → Specialist Agent"
 * topology described in Google's Agent Development Kit (ADK) design guide.
 * A single PerformanceOrchestrator class hosts two logical agent personas:
 *
 *   ┌─────────────────────────────────────────────────────────┐
 *   │                  PerformanceOrchestrator                │
 *   │                                                         │
 *   │   [Auditor Agent] ──► MCP Tool ──► [Patching Agent]    │
 *   │         │                                  │            │
 *   │     Diagnose                          LLM Repair        │
 *   │         └──────── Validation Handrail ──────┘           │
 *   └─────────────────────────────────────────────────────────┘
 *
 * Each "agent" is a pure async function that receives a shared context object
 * and returns an enriched version — the ADK "context-passing" pattern.
 * ============================================================================
 */

import { GoogleGenerativeAI } from "@google/generative-ai";

// ─── Type Definitions ─────────────────────────────────────────────────────────

/**
 * Shared pipeline context threaded through every agent step.
 * ADK PATTERN: Immutable-style context enrichment — each step returns a new
 * object rather than mutating in place, keeping the audit trail clean.
 */
interface PipelineContext {
  readonly filePath: string;
  readonly rawSource?: string;
  readonly auditDiagnostic?: string;
  readonly requiresPatch?: boolean;
  readonly patchPrompt?: string;
  readonly llmResponse?: string;
  readonly validationResult?: ValidationResult;
  readonly completedAt?: string;
}

/**
 * Structured result from the safety validation step.
 */
interface ValidationResult {
  readonly passed: boolean;
  readonly flaggedPatterns: string[];
  readonly summary: string;
}

/**
 * Mimics the response shape returned by the real MCP server tool call.
 * MCP TOOL INTEGRATION: In production this would be replaced by a live
 * MCP client call (e.g. via @modelcontextprotocol/sdk ClientSession).
 */
interface McpToolResponse {
  readonly content: Array<{ type: "text"; text: string }>;
}

// ─── Security Handrails ───────────────────────────────────────────────────────

/**
 * SECURITY HANDRAIL: Patterns considered dangerous in AI-generated patch output.
 *
 * Categories:
 *  - Shell injection vectors  (exec, spawn, eval with shell args)
 *  - Filesystem nukes         (rm -rf, del /f)
 *  - Network exfiltration     (curl, wget, fetch to external hosts)
 *  - Prototype pollution      (__proto__, constructor[prototype])
 *  - Obfuscated eval          (Function("…"), setTimeout("string"))
 */
const DANGEROUS_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: "shell-exec",        pattern: /child_process|\.exec\s*\(|\.spawn\s*\(/ },
  { label: "eval-variant",      pattern: /\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*["'`]/ },
  { label: "filesystem-nuke",   pattern: /rm\s+-rf|rmdir\s+\/s|del\s+\/f|fs\.rmdirSync|fs\.unlinkSync/ },
  { label: "network-exfil",     pattern: /\bcurl\b|\bwget\b|fetch\s*\(\s*["'`]https?:\/\/(?!localhost)/ },
  { label: "proto-pollution",   pattern: /__proto__|constructor\s*\[\s*["']prototype["']\s*\]/ },
  { label: "env-exfiltration",  pattern: /process\.env\.[A-Z_]+.*(?:fetch|axios|http\.get)/ },
];

/**
 * SECURITY HANDRAIL: Core logic anchors that must survive the patch.
 * If the LLM strips these out, the patch is rejected.
 */
const REQUIRED_LOGIC_ANCHORS: ReadonlyArray<RegExp> = [
  /addEventListener\s*\(/, // Original listener must still be registered
];

// ─── MCP Tool Integration (Adapter Layer) ─────────────────────────────────────

/**
 * MCP TOOL INTEGRATION: Adapter that invokes the `analyze_dom_lifecycles` tool.
 *
 * Architecture:
 *  Development / CI  → calls the mock implementation below.
 *  Production        → swap body for a real MCP ClientSession.tools.call(…).
 *
 * The interface contract (McpToolResponse) is identical in both cases,
 * so the Auditor Agent code above this layer never changes.
 *
 * @param filePath - Path to the source file, forwarded verbatim to the MCP server.
 *                   The server itself enforces the directory-traversal guard.
 */
async function callAnalyzeDomLifecyclesTool(
  _filePath: string, // used by the production MCP client stub above; underscore silences noUnusedParameters
  source: string
): Promise<McpToolResponse> {
  // ── PRODUCTION STUB ───────────────────────────────────────────────────────
  // To wire a live MCP server, replace this block with:
  //
  //   import { Client } from "@modelcontextprotocol/sdk/client/index.js";
  //   import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
  //   const transport = new StdioClientTransport({ command: "node", args: ["./dist/index.js"] });
  //   const client = new Client({ name: "orchestrator-client", version: "1.0.0" }, { capabilities: {} });
  //   await client.connect(transport);
  //   const result = await client.callTool({ name: "analyze_dom_lifecycles", arguments: { filePath } });
  //   await client.close();
  //   return result as McpToolResponse;
  // ─────────────────────────────────────────────────────────────────────────

  // ── MOCK IMPLEMENTATION (mirrors exact MCP server logic) ──────────────────
  const hasListener    = /addEventListener\s*\(/.test(source);
  const hasCleanup     = [
    /removeEventListener\s*\(/,
    /return\s*\(\s*\)\s*=>/,
    /return\s+function\s*\(/,
    /AbortController/,
    /\.off\s*\(/,
  ].some((p) => p.test(source));

  let text: string;

  if (!hasListener) {
    text = "OK: No addEventListener usage detected. File is clean.";
  } else if (hasCleanup) {
    text = "OK: addEventListener usage found and a corresponding cleanup pattern is present.";
  } else {
    text =
      "CRITICAL: Memory leak vector detected — addEventListener is used but no " +
      "cleanup (removeEventListener / return () => / AbortController / .off()) " +
      "was found. Unregistered listeners will prevent garbage collection and " +
      "accumulate across component re-mounts.";
  }

  return { content: [{ type: "text", text }] };
}

// ─── PerformanceOrchestrator ──────────────────────────────────────────────────

/**
 * ADK PATTERN: Orchestrator class.
 *
 * Owns the full audit pipeline and delegates to two logical agent personas:
 *  1. Auditor Agent  – runs diagnostic analysis via the MCP tool layer.
 *  2. Patching Agent – constructs a structured LLM prompt and applies the fix.
 *
 * The class itself acts as the "router" in the ADK router–specialist pattern:
 * it decides *which* specialist to invoke based on the context state.
 */
export class PerformanceOrchestrator {
  private readonly gemini: GoogleGenerativeAI;
  private readonly model: string = "gemini-2.5-flash";

  /**
   * SECURITY HANDRAIL: Constructor enforces strict environment pre-flight.
   * Missing API credentials abort execution immediately — before any network
   * calls are made, preventing silent failures or credential-less LLM requests.
   */
  constructor() {
    const apiKey = process.env.GEMINI_API_KEY;

    if (!apiKey || apiKey.trim() === "") {
      throw new Error(
        "[FATAL] GEMINI_API_KEY environment variable is not set. " +
        "The orchestrator requires a valid Gemini API key to operate. " +
        "Set it with: export GEMINI_API_KEY='your-key-here'"
      );
    }

    this.gemini = new GoogleGenerativeAI(apiKey);
    console.log("[Orchestrator] Initialized. Environment pre-flight: PASSED ✓");
  }

  // ── Public API ─────────────────────────────────────────────────────────────

  /**
   * ADK PATTERN: Primary pipeline entry point.
   *
   * Executes the full multi-agent audit loop:
   *   Step A → Auditor Agent (MCP tool invocation)
   *   Step B → Router decision (CRITICAL branch check)
   *   Step C → Patching Agent (LLM-powered repair)
   *   Step D → Validation handrail (output safety scan)
   *
   * @param filePath - Path to the source file to audit.
   * @param source   - Raw source code content to analyse.
   * @returns Fully enriched PipelineContext with all agent outputs.
   */
  async executeAuditPipeline(
    filePath: string,
    source: string
  ): Promise<PipelineContext> {
    console.log(`\n${"═".repeat(60)}`);
    console.log(` Vibe-Audit Pipeline — ${new Date().toISOString()}`);
    console.log(`${"═".repeat(60)}`);

    let ctx: PipelineContext = { filePath, rawSource: source };

    // ── Step A: Auditor Agent ───────────────────────────────────────────────
    ctx = await this.runAuditorAgent(ctx);

    // ── Step B: Router Decision ─────────────────────────────────────────────
    ctx = this.routerDecision(ctx);

    if (!ctx.requiresPatch) {
      console.log("[Router] File is clean. Patching Agent not required.\n");
      return { ...ctx, completedAt: new Date().toISOString() };
    }

    // ── Step C: Patching Agent ──────────────────────────────────────────────
    ctx = await this.runPatchingAgent(ctx);

    // ── Step D: Validation Handrail ─────────────────────────────────────────
    ctx = this.runValidationHandrail(ctx);

    return { ...ctx, completedAt: new Date().toISOString() };
  }

  // ── Step A: Auditor Agent ──────────────────────────────────────────────────

  /**
   * ADK PATTERN: Auditor Agent specialist.
   *
   * Responsibility: invoke the MCP tool layer and record the raw diagnostic.
   * This agent has *no* awareness of patching — single responsibility principle.
   *
   * MCP TOOL INTEGRATION: The call is routed through the adapter function
   * above. Swapping mock → real MCP client requires zero changes here.
   */
  private async runAuditorAgent(ctx: PipelineContext): Promise<PipelineContext> {
    console.log("\n[Auditor Agent] Invoking MCP tool: analyze_dom_lifecycles …");

    const response = await callAnalyzeDomLifecyclesTool(
      ctx.filePath,
      ctx.rawSource ?? ""
    );

    const diagnostic = response.content.map((c) => c.text).join("\n");
    console.log(`[Auditor Agent] Diagnostic: ${diagnostic}`);

    return { ...ctx, auditDiagnostic: diagnostic };
  }

  // ── Step B: Router Decision ────────────────────────────────────────────────

  /**
   * ADK PATTERN: Router / Evaluator step.
   *
   * Reads the Auditor's output and decides whether the Patching Agent
   * should be activated. This is a pure function — no I/O, no side effects.
   *
   * The CRITICAL keyword is the contract boundary between the MCP tool
   * and the orchestration layer.
   */
  private routerDecision(ctx: PipelineContext): PipelineContext {
    const requiresPatch = (ctx.auditDiagnostic ?? "").includes("CRITICAL");
    console.log(
      `\n[Router] Requires patch: ${requiresPatch ? "YES — handing off to Patching Agent" : "NO"}`
    );
    return { ...ctx, requiresPatch };
  }

  // ── Step C: Patching Agent ─────────────────────────────────────────────────

  /**
   * ADK PATTERN: Patching Agent specialist.
   *
   * Responsibility: construct a highly structured LLM system prompt, invoke
   * Gemini, and return the raw LLM response for validation.
   *
   * The prompt engineering here follows the "structured task decomposition"
   * principle from Day 5 of the Gen AI Intensive course — specifying:
   *  • Role framing        (who the model IS)
   *  • Task constraints    (what it MUST and MUST NOT do)
   *  • Output format       (exactly what to return)
   *  • Validation anchors  (invariants that must survive the patch)
   */
  private async runPatchingAgent(ctx: PipelineContext): Promise<PipelineContext> {
    console.log("\n[Patching Agent] Constructing structured repair prompt …");

    const patchPrompt = this.buildPatchPrompt(ctx);
    console.log("[Patching Agent] Prompt built. Invoking Gemini LLM …");

    const generativeModel = this.gemini.getGenerativeModel({
      model: this.model,
      systemInstruction: {
        role: "system",
        parts: [{ text: patchPrompt }],
      },
    });

    const result = await generativeModel.generateContent(
      `Here is the source code that requires remediation:\n\n\`\`\`\n${ctx.rawSource ?? ""}\n\`\`\`\n\n` +
      `Diagnostic from the performance auditor:\n${ctx.auditDiagnostic}\n\n` +
      `Return ONLY the corrected source code — no explanations, no markdown fences.`
    );

    const llmResponse = result.response.text();
    console.log("[Patching Agent] LLM response received.");

    return { ...ctx, patchPrompt, llmResponse };
  }

  /**
   * Builds the structured system prompt for the Patching Agent.
   *
   * ADK PATTERN: "Persona + Constraints + Output Contract" prompting structure,
   * applied following the Day 2 Gen AI Intensive principle of structured task
   * decomposition. The prompt is divided into four explicit sections:
   *
   *  CONTEXT          — Grounds the model in the specific file and diagnostic
   *                     so it does not generate a generic fix.
   *
   *  MANDATORY RULES  — Positive constraints: what the model MUST do.
   *                     Each rule maps to a specific framework pattern
   *                     (React useEffect, Vue onUnmounted, vanilla destroy()).
   *
   *  ABSOLUTE PROHIBITIONS — Negative constraints: what the model MUST NOT do.
   *                     These mirror the DANGEROUS_PATTERNS checked by the
   *                     validation handrail, creating a consistent contract
   *                     between prompt guidance and post-generation enforcement.
   *
   *  OUTPUT CONTRACT  — Specifies exact format (raw source, no markdown, no
   *                     explanations) so the validation step can process the
   *                     response without additional parsing.
   *
   * Separating the prompt from the invocation call allows this function to be
   * unit-tested and versioned independently of the LLM client code.
   */
  private buildPatchPrompt(ctx: PipelineContext): string {
    return `
You are an expert JavaScript/TypeScript memory-safety engineer embedded in an
autonomous AI performance auditor pipeline. Your sole task is to repair source
code that has been flagged for memory leaks by the Vibe-Audit diagnostic system.

═══ CONTEXT ════════════════════════════════════════════════════════════════════
File under repair : ${ctx.filePath}
Auditor diagnostic: ${ctx.auditDiagnostic}

═══ MANDATORY REPAIR RULES ═════════════════════════════════════════════════════
1. Every addEventListener call MUST have a corresponding removeEventListener
   or an equivalent cleanup mechanism (AbortController, .off(), teardown fn).
2. For React components: wrap the listener registration inside useEffect and
   return a cleanup arrow function: return () => { removeEventListener(…) }.
3. For Vue components: register inside onMounted and clean up in onUnmounted.
4. For vanilla JS: expose a destroy() method or return a cleanup function.
5. Do NOT change the business logic, event types, or handler implementations.
6. Do NOT add new external dependencies.
7. Do NOT remove any existing comments or docstrings.

═══ ABSOLUTE PROHIBITIONS ══════════════════════════════════════════════════════
✗ No eval(), new Function(), or dynamic code execution of any kind.
✗ No child_process usage (exec, spawn, fork).
✗ No filesystem destructive operations (rm, unlink, rmdir).
✗ No outbound network calls that were not present in the original source.
✗ No prototype pollution (__proto__, constructor.prototype mutations).

═══ OUTPUT CONTRACT ═════════════════════════════════════════════════════════════
Return ONLY the corrected source code as plain text.
No markdown. No explanations. No diff format. Raw source only.
`.trim();
  }

  // ── Step D: Validation Handrail ────────────────────────────────────────────

  /**
   * SECURITY HANDRAIL: Output validation gate.
   *
   * ADK PATTERN: "Critic" agent role — an independent check that runs after
   * the generative agent to verify output safety before it can be used.
   *
   * Checks performed:
   *  1. Scans for all DANGEROUS_PATTERNS (shell injection, eval, exfil, etc.)
   *  2. Verifies REQUIRED_LOGIC_ANCHORS were preserved by the LLM
   *  3. Produces a structured ValidationResult with a per-flag audit trail
   *
   * This is a pure, synchronous function — zero LLM calls, zero network I/O.
   * It can be independently unit-tested without any mocking.
   */
  private runValidationHandrail(ctx: PipelineContext): PipelineContext {
    console.log("\n[Validation] Running safety scan on LLM-generated patch …");

    const patchedCode = ctx.llmResponse ?? "";
    const flaggedPatterns: string[] = [];

    // Check 1: Dangerous pattern scan
    for (const { label, pattern } of DANGEROUS_PATTERNS) {
      if (pattern.test(patchedCode)) {
        flaggedPatterns.push(`DANGEROUS PATTERN detected: [${label}]`);
        console.warn(`[Validation] ⚠ Flagged: ${label}`);
      }
    }

    // Check 2: Core logic anchor preservation
    for (const anchor of REQUIRED_LOGIC_ANCHORS) {
      if (!anchor.test(patchedCode)) {
        flaggedPatterns.push(
          `CORE LOGIC STRIPPED: Pattern /${anchor.source}/ is missing from the patched output.`
        );
        console.warn(`[Validation] ⚠ Core logic missing: ${anchor.source}`);
      }
    }

    const passed = flaggedPatterns.length === 0;

    const summary = passed
      ? "VALIDATION PASSED: Patch is clean. No dangerous patterns. All core logic anchors preserved."
      : `VALIDATION FAILED: ${flaggedPatterns.length} issue(s) detected. Patch must be discarded.`;

    console.log(`[Validation] ${summary}`);

    const validationResult: ValidationResult = { passed, flaggedPatterns, summary };
    return { ...ctx, validationResult };
  }
}

// ─── CLI Entry Point ──────────────────────────────────────────────────────────

/**
 * Standalone execution harness.
 * Usage: npx ts-node src/orchestrator.ts <filePath>
 *
 * In production this is replaced by the ADK host runtime which injects
 * filePath via the agent's tool call arguments.
 */
async function main(): Promise<void> {
  const filePath = process.argv[2] ?? "leaky.js";

  // Sample leaky source — in production, read from disk or receive via ADK context
  const sampleSource = `
// Example: leaky vanilla JS component
function initWidget() {
  document.getElementById('btn').addEventListener('click', () => {
    console.log('Button clicked');
  });
  window.addEventListener('resize', () => {
    console.log('Window resized');
  });
}
initWidget();
`.trim();

  const orchestrator = new PerformanceOrchestrator();
  const result = await orchestrator.executeAuditPipeline(filePath, sampleSource);

  console.log("\n" + "═".repeat(60));
  console.log(" Pipeline Complete");
  console.log("═".repeat(60));
  console.log(JSON.stringify(result, null, 2));
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`\n[FATAL] ${msg}\n`);
  process.exit(1);
});
