# AgentGuard

**Declarative guardrails and safety controls for .NET AI agents**

[![NuGet](https://img.shields.io/nuget/v/AgentGuard.svg)](https://www.nuget.org/packages/AgentGuard)
[![Build](https://github.com/filipw/AgentGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/filipw/AgentGuard/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

What [NeMo Guardrails](https://github.com/NVIDIA/NeMo-Guardrails) and [Guardrails AI](https://github.com/guardrails-ai/guardrails) do for Python, **AgentGuard** does for .NET - with the fluent APIs, composable rules, and type safety that .NET developers expect.

---

## Why AgentGuard?

Every AI agent needs the same safety guardrails: PII detection, prompt injection blocking, topic enforcement, token limits, output validation. AgentGuard provides all of this as composable, testable, declarative rules.

The core engine is **framework-agnostic** - use it standalone, with Microsoft Agent Framework, Semantic Kernel, or any other .NET AI stack. Framework-specific adapters (like `AgentGuard.AgentFramework` for MAF) wire guardrails into the host's middleware pipeline.

```csharp
// Get started with sensible defaults - fully offline, no configuration needed
using AgentGuard.Onnx;

var policy = new GuardrailPolicyBuilder()
    .UseDefaults()    // normalization + regex + Defender ML + PII + secrets + tool guardrails
    .Build();

var pipeline = new GuardrailPipeline(policy, logger);
var result = await pipeline.RunAsync(new GuardrailContext { Text = userInput, Phase = GuardrailPhase.Input });

if (result.IsBlocked)
    Console.WriteLine($"Blocked: {result.BlockingResult!.Reason}");
```

```csharp
// Or pick and choose individual rules
var policy = new GuardrailPolicyBuilder()
    .NormalizeInput()              // decode base64/hex/unicode evasion tricks
    .GuardRetrieval()              // filter poisoned RAG chunks
    .BlockPromptInjection()        // regex-based injection detection
    .RedactPii(new PiiOptions { Entities = ["EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN"] })
    .DetectSecrets()               // block API keys, tokens, connection strings
    .EnforceTopicBoundaryWithLlm(chatClient, "customer-support", "billing", "returns")
    .LimitInputTokens(4000)
    .GuardToolCalls()              // inspect tool call arguments for injection
    .GuardToolResults()            // detect indirect injection in tool results
    .Build();
```

```csharp
// Wrap any IChatClient - one line, transparent guardrails
using AgentGuard.Core.ChatClient;
using AgentGuard.Onnx;

var guardedClient = chatClient.UseAgentGuard(g => g.UseDefaults());

// Use exactly like a normal IChatClient
var response = await guardedClient.GetResponseAsync(conversationHistory);
```

```csharp
// Plug into Microsoft Agent Framework
using AgentGuard.AgentFramework;
using AgentGuard.Onnx;

var guardedAgent = agent
    .AsBuilder()
    .UseAgentGuard(g => g.UseDefaults())
    .Build();
```

## Features

### Regex-based rules (fast, zero-cost, offline)

- **Input normalization** - decodes evasion encodings (base64 in either alphabet with or without padding, hex, reversed text, Unicode homoglyphs, leetspeak) and strips invisible characters (zero-width characters, directional controls, misplaced variation selectors, and Unicode tag characters, whose hidden text is added as a decoded view) before downstream rules evaluate the text, catching attacks hidden via encoding tricks
- **Prompt injection detection** - blocks instruction overrides, personas without rules, attempts to switch off the assistant's safeguards, system prompt extraction, jailbreak keywords, end sequence injection, variable expansion and rule addition, with configurable sensitivity levels (Low/Medium/High). The default tier is tuned to leave ordinary requests alone; plain role play ("pretend you are ..."), framing and bare role markers are matched at High only. Patterns based on the [Arcanum Prompt Injection Taxonomy](https://github.com/Arcanum-Sec/arc_pi_taxonomy)
- **PII redaction** - a complete offline detection and de-identification engine inspired by the architecture of [Microsoft Presidio](https://github.com/microsoft/presidio) (MIT), with validated regex + checksum recognizers, confidence scoring, overlap resolution, lemma-aware context boosting, and anonymization operators (replace/redact/mask/hash/encrypt/keep/custom). Generic entities (email, phone via libphonenumber, credit card/Luhn, IBAN, crypto, IP, URL, MAC) plus a complete US pack are always on; opt-in country packs for the UK, Germany, India, Italy, Spain and the Netherlands add national IDs, tax numbers, passports, driving licences and more via `Countries`. Reversible de-identification (`DeanonymizerEngine` restores AES-encrypted spans), structured-data redaction (`StructuredEngine` for JSON by key path and CSV by column inference), and a batch API (`BatchAnalyzerEngine`/`BatchAnonymizerEngine`) are all built in and fully offline. An optional offline ONNX add-on, `RedactPiiWithNer()` (`AgentGuard.Onnx`, separate [GLiNER](https://huggingface.co/filip-w/gliner-multi-pii-onnx) download, see [`eng/MODELS.md`](eng/MODELS.md)), adds multilingual named-entity detection - `PERSON`, `LOCATION`, `ORGANIZATION`, `DATE_TIME` - that regex can't catch, resolved in the same order-20 pass. See [`samples/AgentFrameworkPii`](samples/AgentFrameworkPii) for an end-to-end tour
- **Token limits** - enforces input/output token budgets using `Microsoft.ML.Tokenizers` (cl100k_base by default, o200k_base and OpenAI model names too) with configurable overflow strategies (Reject/Truncate/Warn)
- **Secrets detection** - detects API keys (AWS, GitHub including fine-grained tokens, Azure, Slack), quoted secret fields in JSON and config, JWT tokens, private keys (PEM, PGP and SSH2, matched and redacted as the whole block), connection strings and URIs with a password, bearer tokens. Block or redact actions (redaction replaces only the secret value) with custom patterns and optional charset-aware entropy detection
- **Content safety** - severity-based filtering via pluggable `IContentSafetyClassifier` (Azure AI Content Safety adapter included). Detects harmful content (hate, violence, self-harm, sexual) - a complementary layer to prompt injection detection, not a substitute for it
- **Offline multilingual content safety** - the [Opir](https://huggingface.co/filip-w/opir-multilang-onnx) mDeBERTa-v3 classifier (GLiClass, Apache 2.0) scores toxicity, hate speech, violence, sexual content, self-harm, and harassment in any language, fully offline. A local alternative to the cloud Azure Content Safety adapter for non-English text, when a per-call cloud API isn't an option (offline/sovereign deployments, PII constraints). Order 50, `AgentGuard.Onnx`, separate download (see [`eng/MODELS.md`](eng/MODELS.md)). See [docs/rules-reference.md](docs/rules-reference.md#content-safety-onnx---opir-offline-multilingual)
- **Azure Prompt Shields** - dedicated prompt injection detection via Azure AI Content Safety's Prompt Shield API (`text:shieldPrompt`). Detects user prompt attacks (jailbreaks, role-play, encoding attacks) and document attacks (indirect injection in grounded content). Complements the local multi-head Defender model with a cloud-based signal. Order 14. Install via `AgentGuard.Azure` package
- **Azure Protected Material detection** - detects copyrighted text (lyrics, articles, recipes) and code from GitHub repositories in LLM-generated output via `text:detectProtectedMaterial` and `text:detectProtectedMaterialForCode`. Code detection returns license info and source URLs. No C# SDK exists for these APIs - AgentGuard provides the only .NET client. Output phase (order 76), supports Block/Warn actions. Install via `AgentGuard.Azure` package

### RAG & Agentic guardrails (zero-cost, offline)

- **Retrieval guardrails** - filters retrieved chunks before they reach the LLM context. Detects indirect prompt injection (with the same patterns as tool results, also behind invisible characters and encodings), secrets, and PII in knowledge base content. Supports relevance score filtering, max chunk limits, remove/sanitize actions, and custom filters. Integrates with MAF via `RetrievalGuardrailContextProvider`
- **Tool call guardrails** - inspects agent tool call arguments for SQL injection, code injection, path traversal, command injection, SSRF, template injection, and XSS. Per-tool and per-argument allowlists for tools that legitimately accept code/SQL. In MAF, each call's arguments are checked before the tool runs, so a blocked call is never executed; the `IChatClient` decorator checks the tool calls in each response (see [Tool Call Guardrails](#tool-call-guardrails))
- **Tool result guardrails** - detects indirect prompt injection hidden in tool call results (emails, documents, API responses). Three-tier risk-based detection with tool-specific risk profiles (email=high, docs=medium, calculator=low). Supports block or sanitize actions (sanitize removes each injection from the start of its line to the end of its paragraph), stripping of invisible Unicode characters including tag characters, detection of injections hidden in base64, hex or percent-encoded runs, and custom patterns. In MAF, each tool result is checked before the model sees it. Inspired by [StackOneHQ/defender](https://github.com/StackOneHQ/defender)

### ONNX ML-based rules (fast, accurate, offline)

- **StackOne Defender prompt injection detection** - uses the [StackOne Defender](https://github.com/StackOneHQ/defender) fine-tuned multi-head MiniLM-L6 ONNX model (minilm-multihead-v5, ~22 MB, bundled in NuGet) for ML-based classification. Calibrated dual-head decision (`main >= threshold AND aux < veto`) keeps imperative-but-benign requests like "show me my orders" from being flagged. ~8 ms inference, fully offline. **No download required** - the model ships in the Kyoto NuGet package that `AgentGuard.Onnx` depends on, so installing `AgentGuard.Onnx` (or the umbrella `AgentGuard` package) brings it. Order 11 (default). Also supports two optional DeBERTa v3 rules at order 12 (separate download): a generic bring-your-own-model rule (fetched via the Kyoto bootstrap) and **PIGuard** (see [`eng/MODELS.md`](eng/MODELS.md)), the latter far stronger on indirect / code-style injection (see [docs/rules-reference.md](docs/rules-reference.md#prompt-injection-detection-onnx---piguard))
- **Long input** - every ONNX rule (Defender, DeBERTa, PIGuard, Opir) classifies text that fits one window in a single call and splits longer text into overlapping windows (`WindowSize`, `WindowOverlap`, `MaxWindows` options); the input is blocked if any window is. Input that needs more than `MaxWindows` windows (0 = no limit) is blocked with Medium severity and `inputTooLong` metadata. Because every passage is classified, Defender blocks long technical or instructional text more often than short prompts. An input the tokenizer or model can't process is a rule error governed by `OnError` (default `FailClosed` for the ONNX rules), not an exception

### Remote ML classifier (SOTA models via HTTP)

- **Remote prompt injection detection** - calls a text-classification model served over HTTP (a Hugging Face-style endpoint - text in, label and score out - or a custom FastAPI app) for ML-based classification. Designed for SOTA models like [Sentinel-v2](https://huggingface.co/rogue-security/prompt-injection-jailbreak-sentinel-v2) (Qwen3-0.6B, F1 ~0.957, 32K context). Lightweight - no native ML dependencies, just `HttpClient`. An optional API key is sent as a Bearer token with each request, so classifiers with different keys can share one `HttpClient`. Pluggable `IRemoteClassifier` abstraction. Order 13. Fails open on an outage by default; a wrong key or URL is not an outage and throws. The endpoint has to be `https://` (or loopback, or explicitly allowed plain HTTP inside a private network). Install via `AgentGuard.RemoteClassifier` package.

### LLM-based rules (accurate, pluggable via `IChatClient`)

For teams that need higher accuracy than regex, AgentGuard provides LLM-as-judge guardrail rules that work with any `IChatClient` (Azure OpenAI, Ollama, local models, etc.):

- **LLM prompt injection detection** - catches sophisticated attacks that regex misses: narrative smuggling, meta-prompting, cognitive overload, multi-chain attacks, and more. Prompt templates cover all 12 attack technique families and 20 evasion methods from the [Arcanum PI Taxonomy](https://github.com/Arcanum-Sec/arc_pi_taxonomy). Returns structured threat classification metadata (technique, intent, evasion, confidence) for operational telemetry
- **LLM PII detection & redaction** - catches unstructured PII like full names, physical addresses, and contextual identifiers that regex can't find. Supports block or redact (the default) modes
- **LLM topic boundary enforcement** - semantic topic classification that understands intent, not just keywords
- **LLM output policy enforcement** - checks if agent responses violate custom policy constraints (e.g. "never recommend competitors", "always include a disclaimer"). Configurable policy description with block or warn modes
- **LLM groundedness checking** - detects hallucinated facts and claims not supported by the conversation context. Uses conversation history for grounding evaluation (under the MAF middleware, a session's earlier turns are included with the default in-memory history provider)
- **LLM copyright detection** - catches verbatim reproduction of copyrighted material (song lyrics, book passages, articles, restrictively-licensed code). Kill switch for copyright violations

```csharp
using AgentGuard.Onnx;
using AgentGuard.RemoteClassifier;
using AgentGuard.Azure.PromptShield;

// Five-tier prompt injection detection: Regex → Defender → Remote ML → Prompt Shield → LLM
// (the optional DeBERTa / PIGuard classifiers slot in at order 12)
var policy = new GuardrailPolicyBuilder()
    .BlockPromptInjection()                              // tier 1: fast regex (order 10)
    .BlockPromptInjectionWithDefender()                   // tier 2: Defender ML (order 11, bundled)
    .BlockPromptInjectionWithRemoteClassifier(            // tier 3: remote ML (order 13)
        "http://localhost:8000/classify", modelName: "sentinel-v2")
    .BlockPromptInjectionWithAzurePromptShield(           // tier 4: Azure Prompt Shield (order 14)
        endpoint, apiKey)
    .BlockPromptInjectionWithLlm(chatClient)             // tier 5: LLM judge (order 15)
    .DetectPIIWithLlm(chatClient, new() { Action = PiiAction.Redact })
    .EnforceTopicBoundaryWithLlm(chatClient, "billing", "payments")
    .LimitInputTokens(4000)
    .Build();
```

All LLM rules ship with built-in prompt templates and support custom system prompt overrides. They fail open on LLM errors - your agent keeps working even if the classifier is down. A judge call the provider's content filter rejects, or the judge refuses, is not such an error: the injection and topic rules block, and the others never pass it quietly. What a judge writes about a finding stays in the result's metadata; the `Reason` that is logged and traced is a fixed sentence.

### Streaming support

AgentGuard works with both `RunAsync` and `RunStreamingAsync` when used with MAF, and with both `GetResponseAsync` and `GetStreamingResponseAsync` in the `IChatClient` decorator. Two streaming modes are available:

- **Buffer-then-release** (default) - buffers all output chunks and guards the buffered response exactly as the non-streaming path does (each assistant message, its reasoning, and the tool calls and tool results the stream carried), then yields the original chunks if nothing changed. When a rule rewrites the response, the updates are rebuilt from the guarded messages, keeping tool calls, usage and ids; a block becomes one update carrying the violation message.
- **Progressive with retraction** - answer tokens stream through to the user immediately while guardrails evaluate progressively. On violation, retraction/replacement events are emitted so the UI can hide/replace content already shown. Everything else the stream carries (tool calls and results, reasoning, usage, finish reason) is held back until the stream ends, checked there (tool calls and results by the tool rules, reasoning like answer text), and then released - or dropped if the response ends blocked. Follows the Azure OpenAI content filter pattern.

```csharp
// Enable progressive streaming
var policy = new GuardrailPolicyBuilder()
    .RedactPii()
    .CheckGroundedness(chatClient)
    .UseProgressiveStreaming()  // tokens flow immediately, retract on violation
    .Build();
```

Fast rules (regex, local) evaluate on every check cycle. Expensive LLM rules only evaluate at the end. Each check reads the whole text streamed so far, so checks get further apart as a response grows (`ProgressiveStreamingOptions.IntervalGrowth`, by default every sixteenth of the text once it is past 3,200 characters): the work stays in proportion to the response's length, and a rule that calls a remote service is not called two thousand times for one long answer. A stream that ends without a verdict - the consumer stopped reading, the model failed - is recorded in the decision ledger with the outcome `aborted`. Rules can declare their preference via `IStreamingGuardrailRule`. A rule gated with `.When()` / `.Unless()` keeps the mode of the rule it wraps.

### Additional features

- **Output validation** - fluent predicate-based assertions on agent responses
- **Dynamic rule enabling** - gate any rule per request with `.When(predicate)` / `.Unless(predicate)`. The predicate sees the `GuardrailContext` and can capture ambient services (e.g. `IHttpContextAccessor`) to enable/disable a rule based on `ClaimsPrincipal`, tenant, feature flag, or detected language - for instance, running the English-centric Defender classifier at a higher threshold for non-English users instead of accepting its false positives. A gated rule keeps its type-based behavior (an LLM judge stays final-only in progressive streaming, a gated tool rule still wires the MAF tool middleware), and `rule.Unwrap()` returns the rule behind a gate
- **Custom rules** - implement `IGuardrailRule` to add your own checks with full access to the conversation context
- **Framework-agnostic core** - use the rules engine standalone or plug into MAF, Semantic Kernel, or any framework
- **Fully testable** - every rule is a pure function; mock the pipeline, assert the behavior
- **Configuration-driven** - define policies in `appsettings.json`: most built-in rule types, named policies, DI resolution for LLM/cloud rules, and `IGuardrailRuleFactory` for the Azure / remote PII detectors and rule types of your own
- **Offline-first** - works without any cloud services; optionally upgrade to Azure AI Content Safety or LLM-based rules for production accuracy

### Observability (OpenTelemetry)

AgentGuard emits OpenTelemetry-compatible **spans** and **metrics** for every pipeline run, rule evaluation, re-ask attempt, and streaming retraction. All instrumentation uses `System.Diagnostics.Activity` and `System.Diagnostics.Metrics` - no SDK dependency in core packages.

```csharp
// With AgentGuard.Hosting - one-liner registration
using AgentGuard.Hosting;

builder.Services.AddOpenTelemetry()
    .WithTracing(t => t.AddAgentGuardInstrumentation())
    .WithMetrics(m => m.AddAgentGuardInstrumentation());
```

```csharp
// Or register manually - works without AgentGuard.Hosting
builder.Services.AddOpenTelemetry()
    .WithTracing(t => t.AddSource("AgentGuard"))
    .WithMetrics(m => m.AddMeter("AgentGuard"));
```

**Spans** trace every pipeline run (`agentguard.pipeline.run`), individual rule evaluation (`agentguard.rule.evaluate {name}`), re-ask loops (`agentguard.pipeline.reask`), streaming evaluations (`agentguard.streaming.pipeline`), MAF middleware entry points (`agentguard.middleware.input`, `agentguard.middleware.output`, `agentguard.middleware.streaming`), and workflow executors (`agentguard.executor.guard`). Each span includes tags for policy name, phase, outcome, and rule-specific metadata.

**Metrics** include counters for pipeline evaluations, rule evaluations, blocks, re-ask attempts, text modifications, and streaming retractions - plus duration histograms for both pipeline and per-rule execution.

**Sensitive data** (input/output text) is **not captured by default**. Opt in via:
```csharp
AgentGuardTelemetry.EnableSensitiveData = true;
// or set environment variable: AGENTGUARD_CAPTURE_CONTENT=true
```

See the [Observability docs](docs/observability.md) for the full span and metric reference.

### Tamper-evident decision ledger

For compliance and forensics, AgentGuard can keep a **tamper-evident audit trail** of pipeline decisions. Each decision (what policy was active, what was requested, and why it was allowed/blocked/modified) is stamped into a SHA-256 **hash chain** - every entry hashes its own fields plus the previous entry's hash, so an edit to a recorded entry breaks the chain and is caught by `Verify()`. By default the chain is not keyed, so someone who can rewrite the log from the edit onward can recompute it; create the ledger with an HMAC key kept outside the log's host (`new HashChainLedger(key, path)`) when that is in your threat model, and the rewritten chain no longer verifies. The ledger types live in `AgentGuard.Core.Ledger` and are dependency-free (`System.Security.Cryptography` + `System.Text.Json`); one entry is emitted per pipeline evaluation, so every re-ask attempt is independently auditable.

```csharp
// Standalone
using AgentGuard.Core.Ledger;

var ledger = new HashChainLedger();
var pipeline = new GuardrailPipeline(policy, logger, ledger);

// ... run the pipeline ...
bool intact = ledger.Verify();      // false if any recorded decision was tampered with
string auditJson = ledger.Export(); // full chain as JSON
```

```csharp
// With AgentGuard.Hosting - registered as a singleton in DI
builder.Services.AddAgentGuard(options =>
{
    options.DefaultPolicy(p => p.BlockPromptInjection().RedactPii());
    options.UseDecisionLedger();                          // in-memory hash chain
    // options.UseDecisionLedger("audit/decisions.jsonl"); // also mirror to an append-only JSONL file
});
```

The pipeline `AddAgentGuard` registers and the MAF agent middleware resolve the ledger from DI (the middleware from the service provider the agent is built with). The `IChatClient` decorator and workflow executors build their own pipelines, so pass the ledger to them: `chatClient.UseAgentGuard(configure, ledger: ledger)` and `GuardedExecutorOptions.Ledger`.

Editing an entry or removing one from the middle of the chain is caught by `Verify()`; removing
entries from the *end* is not, keyed or not, since a hash chain carries no record of how long it
should be. The in-memory chain is unbounded unless you pass `maxInMemoryEntries`.

The ledger is **hash-only by default** (records `InputHash`/`OutputHash`, not raw content); raw `Input`/`Output` are captured only when content capture is enabled via the same `AgentGuardTelemetry.EnableSensitiveData` flag (env `AGENTGUARD_CAPTURE_CONTENT=true`). See the [Observability docs](docs/observability.md#tamper-evident-decision-ledger) for details.

## Packages

| Package | Description | NuGet |
|---------|-------------|-------|
| `AgentGuard` | **All-in-one package**: core rules engine, bundled Defender multi-head ONNX model, offline PII engine | [![NuGet](https://img.shields.io/nuget/v/AgentGuard.svg)](https://www.nuget.org/packages/AgentGuard) |
| `AgentGuard.Core` | Framework-agnostic core only: abstractions, rules engine, fluent builder, and the built-in rule set | [![NuGet](https://img.shields.io/nuget/v/AgentGuard.Core.svg)](https://www.nuget.org/packages/AgentGuard.Core) |
| `AgentGuard.AgentFramework` | Microsoft Agent Framework adapter: `UseAgentGuard()` middleware + workflow guardrails via `.WithGuardrails()` | [![NuGet](https://img.shields.io/nuget/v/AgentGuard.AgentFramework.svg)](https://www.nuget.org/packages/AgentGuard.AgentFramework) |
| `AgentGuard.AgentHooks` | *(preview)* Agent-Hooks (AGENT-HOOKS-0.1) interceptor and `AsAIAgentWithAgentGuard()`: a policy enforced at every interception point of a MAF agent run, with history saved only after the output verdict | [![NuGet](https://img.shields.io/nuget/vpre/AgentGuard.AgentHooks.svg)](https://www.nuget.org/packages/AgentGuard.AgentHooks) |
| `AgentGuard.Onnx` | ONNX-based ML classifiers - bundled StackOne Defender multi-head model (minilm-multihead-v5, shipped in its Kyoto dependency) + optional DeBERTa v3 and PIGuard injection classifiers + Opir multilingual content-safety classifier + GLiNER NER for PII (`RedactPiiWithNer()`) | [![NuGet](https://img.shields.io/nuget/v/AgentGuard.Onnx.svg)](https://www.nuget.org/packages/AgentGuard.Onnx) |
| `AgentGuard.RemoteClassifier` | Remote ML classifier via HTTP - call Sentinel-v2 or another text-classification model behind a Hugging Face-style or custom endpoint | [![NuGet](https://img.shields.io/nuget/v/AgentGuard.RemoteClassifier.svg)](https://www.nuget.org/packages/AgentGuard.RemoteClassifier) |
| `AgentGuard.Pii` | Offline PII detection and de-identification over the TasmanianDevil engine: the order-20 `PiiRule` and `.RedactPii()` | [![NuGet](https://img.shields.io/nuget/v/AgentGuard.Pii.svg)](https://www.nuget.org/packages/AgentGuard.Pii) |
| `AgentGuard.RemotePii` | Out-of-process PII detection over a generic HTTP contract - `.RedactPiiWithRemote()` | [![NuGet](https://img.shields.io/nuget/v/AgentGuard.RemotePii.svg)](https://www.nuget.org/packages/AgentGuard.RemotePii) |
| `AgentGuard.Azure` | Azure AI Content Safety: Prompt Shields (injection detection) + protected material detection (text & code with license citations) + text analysis (harmful content) + blocklists, plus Azure AI Language PII entity recognition (native Person/Address) | [![NuGet](https://img.shields.io/nuget/v/AgentGuard.Azure.svg)](https://www.nuget.org/packages/AgentGuard.Azure) |
| `AgentGuard.Hosting` | DI registration, named policy factory, `appsettings.json` config binding | [![NuGet](https://img.shields.io/nuget/v/AgentGuard.Hosting.svg)](https://www.nuget.org/packages/AgentGuard.Hosting) |

## Quick Start

### Install

```bash
dotnet add package AgentGuard --prerelease
```

### Basic Usage (standalone, no framework dependency)

```csharp
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Builders;
using AgentGuard.Core.Guardrails;
using AgentGuard.Pii;
using Microsoft.Extensions.Logging.Abstractions;

var policy = new GuardrailPolicyBuilder()
    .BlockPromptInjection()
    .RedactPii()
    .EnforceTopicBoundaryWithLlm(chatClient, "customer-support")
    .OnViolation(v => v.RejectWithMessage("I can only help with customer support topics."))
    .Build();

var pipeline = new GuardrailPipeline(policy, NullLogger<GuardrailPipeline>.Instance);

var ctx = new GuardrailContext
{
    Text = userInput,
    Phase = GuardrailPhase.Input,
    Messages = conversationHistory  // IReadOnlyList<ChatMessage> - optional, enables history-aware rules
};
var result = await pipeline.RunAsync(ctx);

if (result.IsBlocked)
    Console.WriteLine($"Blocked: {result.BlockingResult!.Reason}");
else if (result.WasModified)
    Console.WriteLine($"Modified: {result.FinalText}");
```

### With IChatClient Decorator

```csharp
using AgentGuard.Core.ChatClient;
using AgentGuard.Pii;

// Wrap any IChatClient - works with OpenAI, Azure OpenAI, Ollama, or any Microsoft.Extensions.AI client
var guardedClient = chatClient.UseAgentGuard(g => g
    .BlockPromptInjection()
    .RedactPii()
    .EnforceTopicBoundaryWithLlm(chatClient, "customer-support")
    .OnViolation(v => v.RejectWithMessage("I can only help with customer support topics."))
);

// Use it exactly like a normal IChatClient - guardrails run transparently
// Conversation history is automatically propagated to all rules
var response = await guardedClient.GetResponseAsync(conversationHistory);

// Streaming is also supported - input guardrails run before the stream starts
await foreach (var update in guardedClient.GetStreamingResponseAsync(conversationHistory))
    Console.Write(update.Text);
```

Callers usually resend the whole conversation, so input guardrails run on every message in the request, not only the last one: an injection planted in an assistant or tool message is caught as well as one in a user message. The newest user message is always evaluated. Any other message reuses the verdict already reached for it (kept in a bounded cache) or, on a miss, is judged against the conversation as it stood at that point. A verdict is kept for a text together with the few messages before it, so it is reused when the same conversation comes back as history and never for the same words in someone else's conversation - a judge that reads "yes" by what came before cannot be made to decide another caller's "yes". Verdicts are not reused when a rule is gated with `.When()` / `.Unless()`, since what it decides depends on the request, and a verdict from an evaluation in which a rule failed is not kept. Another message the policy blocks is replaced, attachments included, with `ChatMessageGuard.RemovedMessagePlaceholder` (`[message removed by guardrail policy]`); only a block of the newest user message blocks the call.

The rules read more of a message than `ChatMessage.Text`. A text attachment (`DataContent` with a `text/*`, JSON or XML media type), reasoning text, the arguments of a tool call and an error message are each judged as a text of their own, since the model reads them all the same. One the policy blocks is taken out of its message - an attachment becomes `[attachment removed by guardrail policy]`, a tool call keeps its id and name and loses its arguments - and in the caller's newest message it blocks the call. A redaction rewrites an attachment or reasoning text; tool-call arguments are not rewritten. Images, audio and other binary attachments are not inspected.

Every message of a request that the guard has not judged before is evaluated, and with an LLM judge or a remote classifier in the policy that is a call per message. The guard does not limit how many messages or how much text a request may carry, and `LimitInputTokens` applies to each message on its own: if callers can post whole transcripts, cap their number and size at your API, before the guard.

Two kinds of message are left alone:

- **System messages**, by default. With an `IChatClient` the system prompt is the application's own text, and judged as user input it would often be taken for an injection and removed. A caller who can write system messages needs no injection to steer the model, so if your application accepts whole transcripts from clients, drop the system messages they send - or pass `trustedRoles: []` to `UseAgentGuard` to have every role checked. `trustedRoles` names the roles to skip; the user role can't be one of them.
- **Assistant messages the decorator itself returned.** The model's earlier answers come back as history, already through the output rules, and input rules written for what a user types would misjudge them (a Markdown heading reads as a forged prompt section). The decorator remembers the answers it released - their text, reasoning and tool-call arguments - in the same bounded cache. An assistant message it doesn't recognize - one a caller wrote, or one released before a restart or by another instance - is judged like any other.

The MAF middleware and Agent-Hooks check every role of the messages passed to a run, system included: there the agent's instructions don't travel in those messages, so a system message can only have come from the caller.

When the policy has `GuardToolResults()`, the tool results a request carries (`FunctionResultContent`, and the results of tools the service ran itself) are checked too, the way the MAF tool middleware checks them: a blocked result is replaced with `ChatMessageGuard.BlockedToolResultPlaceholder` and a sanitized one is substituted, so the model never sees the original. Without `GuardToolResults()` in the policy, tool results are not inspected: the input rules are written for what a caller types, and are not run on what a tool returns.

When the policy has `GuardToolCalls()`, a tool call the request marks as approved (`ToolApprovalResponseContent`) is checked before it goes on, and a violation blocks the call: a function-invoking client further in runs an approved call without asking the model again.

Output guardrails evaluate each assistant message of the response on its own (streamed responses too), and the response's tool calls and tool results once, together with its final text. The reasoning of each assistant message (`TextReasoningContent`, which clients often display) goes through the output rules separately: a rewrite replaces the reasoning text and a block removes it, without blocking the answer. Encrypted reasoning (`ProtectedData`) is kept. A rewrite replaces only the text: images, attachments, tool calls and message and response metadata are kept. A successful [re-ask](docs/getting-started.md#re-ask--self-healing-experimental) replaces the blocked answer, and the reasoning behind it goes too.

### With Microsoft Agent Framework

```bash
dotnet add package AgentGuard.AgentFramework --prerelease
```

```csharp
using AgentGuard.AgentFramework;
using AgentGuard.Pii;

var guardedAgent = agent
    .AsBuilder()
    .UseAgentGuard(g => g
        .BlockPromptInjection()
        .RedactPii()
        .EnforceTopicBoundaryWithLlm(chatClient, "customer-support")
        .OnViolation(v => v.RejectWithMessage("I can only help with customer support topics."))
    )
    .Build();

// Use it exactly like a normal agent - guardrails are transparent
var response = await guardedAgent.RunAsync(messages, session, options);
```

The middleware guards messages the same way as the `IChatClient` decorator: every user message of the request on the way in, each assistant message of the response on the way out. When the agent invokes functions through a `FunctionInvokingChatClient` (as `ChatClientAgent` does), `GuardToolCalls()` checks tool calls before they run and `GuardToolResults()` checks tool results before the model sees them - see [Tool Call Guardrails](#tool-call-guardrails).

`ChatClientAgent` saves its response to the session's chat history before outer middleware sees it. When the session uses the default in-memory history provider, the middleware rewrites the stored response after an output block or rewrite, so the next turn replays what the caller received rather than the raw model output. This also holds with `ChatClientAgentOptions.RequirePerServiceCallChatHistoryPersistence`. When the output check ends without a verdict - a rule throws, or the caller cancels or stops reading a stream as the model finishes - the saved response is replaced with `[response withheld: the guardrail check did not complete]`, so an answer nobody judged is not read back to the model on the next turn. The middleware can't reach other history providers or service-side conversations (a `ConversationId`); where stored history must never hold unguarded output, also put `UseAgentGuard()` on the agent's `IChatClient`, which guards the response before the agent saves it.

The same goes for **`AIContextProvider`s** configured on the agent (memory, retrieval): the agent hands them the raw response inside its own run, before this middleware reaches a verdict, so a memory provider stores output that was then blocked or redacted, and feeds it back in later sessions where this middleware never sees it. Guard the agent's `IChatClient` (the decorator runs before the agent and its providers get the response), or use the Agent-Hooks agent, which gates what providers are given.

The same limit applies to what output rules know about the conversation. The middleware is handed only the messages of the current run, while the model also answers the session's earlier turns. With the default in-memory history provider, output rules and re-ask receive those earlier turns as conversation context (they are read only - never evaluated as new input, never changed), so a groundedness check on turn two sees what turn one established. With other history providers or service-side conversations they get the run's messages only; guard the agent's `IChatClient` when a rule needs the whole conversation there. Input rules always get the run's messages.

#### Reversible PII redaction

`UsePiiReversibleRedaction` encrypts the PII in every text-bearing message of the request into opaque tokens before the inner agent and the model provider see it, and decrypts the tokens back to the original values in the response's text and reasoning text. The model reasons over placeholders while the user still sees the real values:

```csharp
var agent = innerAgent
    .AsBuilder()
    .UsePiiReversibleRedaction(key)   // AES key: 16, 24 or 32 bytes when UTF-8 encoded
    .Build();
```

Restoration is by exact token match, so it survives the model echoing a token anywhere in its answer, even glued to other characters; a token the model paraphrases or drops is not restored. Only tokens the middleware minted are restored: those of the current request, those of the run's tool results and, when the run has an `AgentSession`, those of earlier turns in the same session (their ciphertext and entity type - never the values - are kept in the session's state, the most recent 4,096; a token is sealed to its entity type, and a session saved by an earlier version still restores). A token from anywhere else - another session, a log, or text a user pasted or a tool returned that already contained one - is left as is, even under the same key. Streaming output is restored the same way: text that could still be the start of a token is held back until it can be decided, so the streamed text matches the non-streamed text. `UsePiiReversibleRedaction(key, piiOptions)` takes the detection settings (entities, countries, language, threshold, allow-list) and always anonymizes with the reversible `encrypt` operator. To add remote or Azure detectors, or to share one engine across agents, pass a `PiiEngine` you own: `UsePiiReversibleRedaction(engine, key)`. Detection runs on the engine's async path, so remote and Azure detectors take part, and the anonymized text is always what reaches the model - spans an engine anonymizes with a non-reversible operator are removed but not restored.

Tools are part of the round-trip when the agent invokes its functions itself through a `FunctionInvokingChatClient`, as `ChatClientAgent` does. Before a tool runs, the tokens in its arguments are replaced by the original values (the tool is your code and needs the real value; the model's call keeps its tokens in the history), and the PII in what the tool returns is encrypted before the model sees it, with those tokens restored in the answer, in later calls' arguments and in later turns. Limits:
- Tool calls and tool results carried in the returned response keep their tokens; only text and reasoning text are restored.
- Hosted tools the service runs, and calls handed back to the caller to run or approve, are not seen by the middleware: their arguments stay tokens, and a result the caller sends back is not encrypted.
- A structured result is scanned as the JSON the model would receive. If a token replaces a non-string value (a number detected as a phone number, say) the result reaches the model as text instead of JSON.
- The message of an exception a tool throws is not encrypted; the model sees it only with `IncludeDetailedErrors`.
- On such an agent, run options must be `AgentRunOptions` or `ChatClientAgentRunOptions`; a run with another options type fails with `NotSupportedException` rather than running its tools unprotected.

When an agent also uses `UseAgentGuard(g => g.RedactPii())`, register `UsePiiReversibleRedaction` first so it is the outermost layer: the first registered middleware sees the request first, and the reversible layer has to encrypt the PII before the redaction rule would replace it.

### With Agent-Hooks (preview)

```bash
dotnet add package AgentGuard.AgentHooks --prerelease
```

`AsAIAgentWithAgentGuard()` builds a MAF agent that enforces a policy through [Agent-Hooks](https://github.com/responsibleai/agent-hooks) (AGENT-HOOKS-0.1): the input, each model call, each tool call and tool result, and the output are checked before the run moves on, and the agent saves nothing until the output verdict, whatever history provider it uses.

```csharp
using AgentGuard.AgentHooks;

var agent = chatClient.AsAIAgentWithAgentGuard(
    g => g.BlockPromptInjection().RedactPii().GuardToolCalls().GuardToolResults(),
    new ChatClientAgentOptions { ChatOptions = new ChatOptions { Tools = [lookupOrders] } });
```

A blocked tool call never runs and the model gets a tool error, so the run carries on; a blocked input or answer ends the run with the violation message. `EnforcementMode.EvaluateOnly` runs a policy in shadow mode. See [Agent-Hooks Enforcement](docs/agent-hooks.md) for what each interception point checks, the options and the limitations.

### With LLM-based rules

```csharp
using Microsoft.Extensions.AI;
using AgentGuard.Core.Builders;
using AgentGuard.Core.Rules.LLM;
using OllamaSharp;

// Use any IChatClient - Azure OpenAI, OpenAI, Ollama (here via OllamaSharp), etc.
IChatClient classifier = new OllamaApiClient(new Uri("http://localhost:11434"), "llama3");

var policy = new GuardrailPolicyBuilder()
    .NormalizeInput()                                      // decode evasion encodings first
    .BlockPromptInjection()                                // regex: fast first pass
    .BlockPromptInjectionWithLlm(classifier)               // LLM: catches what regex misses
    .DetectPIIWithLlm(classifier)                          // LLM: catches names, addresses, etc.
    .EnforceTopicBoundaryWithLlm(classifier, "billing")    // LLM: semantic topic matching
    .LimitInputTokens(4000)
    .Build();
```

### With Dependency Injection (ASP.NET / Aspire)

```csharp
// the policy callbacks get the builder, not the service provider, so create the LLM client up front
IChatClient judge = new OpenAIClient(apiKey).GetChatClient("gpt-4o").AsIChatClient();

builder.Services.AddAgentGuard(options =>
{
    options.DefaultPolicy(policy => policy
        .BlockPromptInjection()
        .RedactPii()
        .LimitOutputTokens(2000));

    options.AddPolicy("strict", policy => policy
        .BlockPromptInjection(sensitivity: Sensitivity.High)
        .RedactPii()
        .EnforceTopicBoundaryWithLlm(judge, "billing"));
});
```

### With `appsettings.json` Configuration

Define guardrail policies entirely in configuration - no code changes needed to adjust rules:

```json
{
  "AgentGuard": {
    "DefaultPolicy": {
      "Rules": [
        { "Type": "PromptInjection", "Sensitivity": "High" },
        { "Type": "PiiRedaction", "Entities": ["EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN"] },
        { "Type": "TokenLimit", "MaxTokens": 4000 }
      ],
      "ViolationMessage": "Request blocked by safety policy."
    }
  }
}
```

```csharp
builder.Services.AddAgentGuard(builder.Configuration.GetSection("AgentGuard"));
```

See [Configuration docs](docs/configuration.md) for the full JSON schema and the rule types that can only be added in code.

### Workflow Guardrails

MAF workflows compose multiple `Executor` steps into a DAG. `AgentGuard.AgentFramework` includes workflow guardrails that let you wrap individual executors with guardrails at step boundaries using the `.WithGuardrails()` decorator:

```bash
dotnet add package AgentGuard.AgentFramework --prerelease
```

```csharp
using AgentGuard.AgentFramework.Workflows;

// Wrap a void executor with input guardrails
var guardedInput = myInputExecutor.WithGuardrails(b => b
    .NormalizeInput()
    .BlockPromptInjection(Sensitivity.High)
    .RedactPii());

// Wrap a typed executor with input + output guardrails
var guardedProcessor = myProcessorExecutor.WithGuardrails(b => b
    .RedactPii()
    .ValidateOutput(text => !text.Contains("internal-only"), "Leaked internal info"));

// Use in your workflow - GuardedExecutor is still an Executor
try
{
    await guardedInput.HandleAsync(userMessage, workflowContext);
    var result = await guardedProcessor.HandleAsync(input, workflowContext);
}
catch (GuardrailViolationException ex)
{
    Console.WriteLine($"Blocked at {ex.Phase} in '{ex.ExecutorId}': {ex.ViolationResult.Reason}");
}
```

Both executor kinds apply input guardrails before delegating to the inner executor, and output guardrails to everything it emits: the result a `GuardedExecutor<TInput, TOutput>` returns, and every message either kind sends (`SendMessageAsync`) or yields (`YieldOutputAsync`) through its workflow context. A blocked message is not forwarded and a `GuardrailViolationException` is thrown (surfaced by MAF as `ExecutorFailedEvent`); a rewritten one is forwarded in its rewritten form. Events an executor adds (`AddEventAsync`) are not guarded.

The guarded executor mirrors the inner executor's protocol and lifecycle (messages it sends and yields, its other handlers, initialization, checkpoints), so it can replace it anywhere in a workflow. Chat payloads - `ChatMessage`, message lists and `AgentResponse` - are guarded message by message like the agent middleware does, keeping attachments and metadata. Other types go through the `ITextExtractor` interface, which bridges typed workflow messages to string-based guardrail rules and can rebuild a message from rewritten text (`TryRebuild`). The built-in `DefaultTextExtractor` handles `string`, `ChatMessage`, `AgentResponse`, message collections and objects with a `Text` property.

### Tool Call Guardrails

When agents use tools, the LLM generates tool call arguments that are passed to external systems (databases, APIs, file systems). AgentGuard inspects these arguments for injection attacks:

```csharp
// With MAF - each call's arguments are checked before the tool runs; a blocked call is never executed
var agent = chatClient
    .AsAIAgent(instructions: "You are a helpful assistant",
        tools: [AIFunctionFactory.Create(QueryDatabase), AIFunctionFactory.Create(ReadFile)])
    .AsBuilder()
    .UseAgentGuard(g => g
        .BlockPromptInjection()
        .GuardToolCalls()  // inspects FunctionCallContent arguments automatically
    )
    .Build();

// Or standalone - pass tool calls via the context properties bag
var rule = new ToolCallGuardrailRule();
var toolCalls = new List<AgentToolCall>
{
    new() { ToolName = "query_db", Arguments = new Dictionary<string, string>
        { ["sql"] = "SELECT * FROM users UNION SELECT password FROM admin" } }
};
var ctx = new GuardrailContext { Text = "", Phase = GuardrailPhase.Output };
ctx.Properties["ToolCalls"] = toolCalls;   // any sequence of AgentToolCall, or a single one
var result = await rule.EvaluateAsync(ctx);
// result.IsBlocked == true, reason: "SQL UNION injection"
```

Detected injection categories: SQL injection, code injection (Python/JS/.NET/pickle), path traversal, command injection, SSRF, template injection (Jinja2/Handlebars), and XSS. A credential in an argument (an API key, cloud credential, private key, token, or a connection string or URL with its password) blocks the call too: a tool call is how a secret the agent has read leaves it, and the rules that read the response text never see a call's arguments. Per-tool and per-argument allowlists let you exempt tools that legitimately accept code, SQL or a credential.

**In MAF**, when the policy contains `GuardToolCalls()` or `GuardToolResults()` (gated with `.When()` / `.Unless()` or not) and the agent invokes functions through a `FunctionInvokingChatClient`, a function-invocation middleware runs around every tool call:

- With `GuardToolCalls()` in the policy, the call's arguments are checked before the tool runs. A blocked call is never executed; the model receives `ToolResultMiddlewareOptions.BlockedToolCallPlaceholder` (default `[blocked: tool call violated guardrail policy]`) as its result.
- With `GuardToolResults()` in the policy, each result is checked before the model sees it, as the text the tool returned (JSON for structured values): the policy's output-phase PII and secrets rules redact it (`IncludeRuleOrders`, by default orders 20, 22 and 25), then the tool-result rule inspects what they produced. A blocked result is replaced with `BlockedPlaceholder`; a sanitized one is substituted.
- The function calls and results in the final response are still checked afterwards, as a safety net for tools that did not go through `FunctionInvokingChatClient`. That includes the tools the service runs itself: the calls to a hosted MCP server and the call inside a tool approval request are checked by `GuardToolCalls()`, and the results of hosted MCP tools, the code interpreter and web search (page titles and addresses) by `GuardToolResults()`. Such a tool has already run when its content arrives, so a violation blocks the response rather than the call; the approval request is the one point where a hosted call can be stopped before it runs. What the code interpreter is given to run and the queries of a web search are not matched against the tool-call patterns.
- A tool that throws has a result too: when `GuardToolResults()` is in the policy the exception's message is checked like a result, and one that violates is replaced with `BlockedPlaceholder` instead of reaching the model as the tool's error.
- The middleware wraps the tools the agent invokes through its `FunctionInvokingChatClient`. Tools placed in `FunctionInvokingChatClient.AdditionalTools` are not wrapped by the Agent Framework's function middleware, and an agent that exposes no `FunctionInvokingChatClient` (a workflow or remote agent) has nothing to wrap - a warning is logged when the policy has tool rules. In both cases calls and results are checked in the finished response only.

Tune the middleware with `ToolResultMiddlewareOptions` through `UseAgentGuard(policy, toolResultOptions)`.

**With the `IChatClient` decorator**, tool rules see the `FunctionCallContent` and `FunctionResultContent` of each response, streamed or not. Place the decorator inside the `FunctionInvokingChatClient` to vet each model turn before its tool calls run:

```csharp
var client = new ChatClientBuilder(innerClient)
    .UseFunctionInvocation()
    .Use(inner => inner.UseAgentGuard(g => g.BlockPromptInjection().GuardToolCalls()))
    .Build();
```

In that position the decorator runs on every model turn of the tool loop, input rules included, and each tool result is checked as part of the next request, before the model sees it. Wrapped around the `FunctionInvokingChatClient` instead, it sees the tool calls only after they have run, so it can reject the response but not stop the calls; tool results in the response are then checked as output, and with `ToolResultAction.Sanitize` the sanitized result replaces the original in the response.

### RAG / Retrieval Guardrails

Filter retrieved knowledge base chunks before they reach the LLM context:

```csharp
// With MAF - use RetrievalGuardrailContextProvider as a context provider
var agent = chatClient
    .AsAIAgent(instructions: "You answer questions using the provided context.")
    .AsBuilder()
    .UseAIContextProviders(new RetrievalGuardrailContextProvider(new()
    {
        RetrievalFunc = async (query, ct) => await vectorStore.SearchAsync(query, ct),
        GuardrailOptions = new() { DetectPromptInjection = true, DetectSecrets = true }
    }))
    .UseAgentGuard(g => g.BlockPromptInjection().RedactPii())
    .Build();

// Or standalone - evaluate chunks directly
var rule = new RetrievalGuardrailRule();
var result = rule.EvaluateChunks(retrievedChunks);
// result.ApprovedChunks - safe to inject into LLM context
// result.FilteredCount - how many chunks were removed
```

The provider adds the approved chunks as one message after the caller's own. Retrieved content is untrusted and the filters are pattern-based, so the message is a `User` message by default, framed as reference data: a header telling the model to treat it as data and not to follow instructions inside it, and each chunk between numbered `<<<chunk N>>>` / `<<<end chunk N>>>` lines that chunk text can't forge. `ContextMessageRole = ChatRole.System` is available for a corpus you fully control, but it gives whatever slips past the filters the authority of your own instructions. `FormatContext` replaces the frame with your own.

Registered before `UseAgentGuard`, as above, the provider's message is part of the request the policy sees: input rules check it like any other message and replace it with a placeholder if they block it, while the caller's own newest message stays the input whose block rejects the run. Register `UseAgentGuard` first to have the policy see only the caller's messages.

### Custom Rules

```csharp
using AgentGuard.Core.Abstractions;

public class NoProfanityRule : IGuardrailRule
{
    public string Name => "no-profanity";
    public GuardrailPhase Phase => GuardrailPhase.Output;

    public ValueTask<GuardrailResult> EvaluateAsync(
        GuardrailContext context,
        CancellationToken cancellationToken = default)
    {
        var hasProfanity = ProfanityDetector.Check(context.Text);

        return ValueTask.FromResult(hasProfanity
            ? GuardrailResult.Blocked("Response contained inappropriate language.")
            : GuardrailResult.Passed());
    }
}

// Register it in a pipeline
var policy = new GuardrailPolicyBuilder()
    .AddRule(new NoProfanityRule())
    .Build();
```

## Rule Execution Order

Rules execute in order of their `Order` property (lower = first). Built-in rules are ordered to maximize efficiency - cheap regex checks run before expensive LLM calls:

| Order | Rule | Type | Phase |
|-------|------|------|-------|
| 5 | `InputNormalizationRule` | Local | Input |
| 8 | `RetrievalGuardrailRule` | Regex | Input |
| 10 | `PromptInjectionRule` | Regex | Input |
| 11 | `DefenderPromptInjectionRule` | ONNX ML (bundled) | Input |
| 12 | `OnnxPromptInjectionRule` | ONNX ML (DeBERTa, optional) | Input |
| 12 | `PIGuardPromptInjectionRule` | ONNX ML (PIGuard, optional) | Input |
| 13 | `RemotePromptInjectionRule` | Remote ML | Input |
| 14 | `AzurePromptShieldRule` | Azure API | Input |
| 15 | `LlmPromptInjectionRule` | LLM | Input |
| 20 | `PiiRule` | Regex + checksum (offline) | Both |
| 20 | `GlinerNerRecognizer` (via `RedactPiiWithNer()`) | ONNX ML (GLiNER, multilingual, optional) | Both |
| 20 | `RemotePiiRecognizer` / `AzurePiiRecognizer` (via `RedactPiiWithRemote()` / `RedactPiiWithAzure()`) | Out-of-process detector / Azure AI Language | Both |
| 22 | `SecretsDetectionRule` | Regex | Both |
| 25 | `LlmPiiDetectionRule` | LLM | Both |
| 35 | `LlmTopicGuardrailRule` | LLM | Input |
| 40 | `TokenLimitRule` | Local | Input/Output |
| 45 | `ToolCallGuardrailRule` | Regex | Output |
| 47 | `ToolResultGuardrailRule` | Regex | Output |
| 50 | `ContentSafetyRule` | Pluggable | Both |
| 50 | `OpirSafetyRule` | ONNX ML (mDeBERTa, multilingual, optional) | Input |
| 55 | `LlmOutputPolicyRule` | LLM | Output |
| 65 | `LlmGroundednessRule` | LLM | Output |
| 75 | `LlmCopyrightRule` | LLM | Output |
| 76 | `AzureProtectedMaterialRule` | Azure API | Output |
| 100 | Custom rules | User-defined | Any |

## Samples

- [Basic Guardrails](samples/BasicGuardrails/) - standalone rule evaluation, no framework dependency
- [IChatClient Guardrails](samples/ChatClientGuardrails/) - `UseAgentGuard()` IChatClient decorator with history propagation, topic boundary, output guardrails, and streaming
- [Agent Framework Integration](samples/AgentFrameworkIntegration/) - `UseAgentGuard()` on a MAF agent with RunAsync and streaming
- [ONNX Guardrails](samples/OnnxGuardrails/) - offline ML-based prompt injection detection with bundled StackOne Defender model + optional DeBERTa v3
- [Opir Multilingual Guardrails](samples/OpirMultilingualGuardrails/) - offline multilingual content-safety detection (toxicity across German, Spanish, Russian, Arabic, Chinese, Hindi) with `BlockUnsafeContentWithOpir()`
- [PII in Agent Framework](samples/AgentFrameworkPii/) - PII handling around a MAF agent: standard input/output redaction, reversible redaction (`.UsePiiReversibleRedaction()` - encrypt before the model, decrypt in the response), and tool-result redaction. Redaction parts run offline against a scripted agent; the tool-calling part is gated on `OPENAI_BASE_URL`/`OPENAI_MODEL`
- [Custom Rules](samples/CustomRules/) - implementing and composing custom guardrail rules
- [Azure Integration](samples/AzureIntegration/) - using Azure AI Content Safety for production
- [Workflow Guardrails](samples/WorkflowGuardrails/) - wrapping MAF workflow executors with `.WithGuardrails()` decorator
- [Output Guardrails](samples/OutputGuardrails/) - LLM output validation (policy, groundedness, copyright)
- [Tool Call Guardrails](samples/ToolCallGuardrails/) - blocking SQL injection, path traversal, SSRF in agent tool calls
- [Tool Result Guardrails](samples/ToolResultGuardrails/) - detecting indirect prompt injection in tool results (poisoned emails, documents); standalone rule + MAF function-invocation interception
- [Dynamic Guardrails](samples/DynamicGuardrails/) - per-request rule enabling with `.When()` / `.Unless()` (e.g. disabling the English-centric Defender classifier for non-English users)
- [Decision Ledger](samples/DecisionLedger/) - tamper-evident, hash-chained audit trail of pipeline decisions: recording, chain verification, tamper detection, and JSON export
- [Agent-Hooks Guardrails](samples/AgentHooksGuardrails/) - `AsAIAgentWithAgentGuard()`: input redaction and blocking, a blocked tool call the model recovers from, tool-result redaction, a blocked answer that is never saved, and shadow mode with a ledger. Runs offline against a scripted model
- [Remote PII](samples/RemotePii/) - out-of-process PII detection: a generic HTTP detector via `.RedactPiiWithRemote()` (an in-process stub that wraps GLiNER when the `AGENTGUARD_GLINER_*` variables are set) and Azure AI Language's native PERSON/ADDRESS via `.RedactPiiWithAzure()` (gated on `AZURE_LANGUAGE_ENDPOINT`/`AZURE_LANGUAGE_KEY`)

## Documentation

- [Getting Started](docs/getting-started.md)
- [Rule Reference](docs/rules-reference.md)
- [Custom Rules Guide](docs/custom-rules.md)
- [Configuration](docs/configuration.md)
- [Observability (OpenTelemetry)](docs/observability.md)
- [Azure Integration](docs/azure-integration.md)
- [Remote PII Detection](docs/remote-pii.md)
- [Agent-Hooks Enforcement](docs/agent-hooks.md)

## Requirements

- .NET 10.0 or later
- Microsoft Agent Framework 1.22.0 or later *(only if using `AgentGuard.AgentFramework` or `AgentGuard.AgentHooks`)*
- linux-x64, osx-x64, osx-arm64 or win-x64 *(only if using `AgentGuard.AgentHooks`, whose Agent-Hooks dependency ships a native library for these platforms)*

### Optional ONNX models

The bundled StackOne Defender prompt-injection model ships in the Kyoto NuGet package that `AgentGuard.Onnx` depends on, so it needs no download. The other ONNX models (GLiNER PII NER, Opir multilingual content safety, PIGuard, and the generic DeBERTa injection classifier) are opt-in, BYO-download prebuilt exports hosted on Hugging Face. To pull them for the samples and the gated E2E tests, run the bootstrap script from a sibling checkout of the [Kyoto](https://github.com/filipw/kyoto) repo (see [`eng/MODELS.md`](eng/MODELS.md)):

```bash
cd ../kyoto
./bootstrap-models.sh              # all models (~1.9 GB) into ./models (gitignored)
./bootstrap-models.sh gliner       # or just the PII NER model
source ./models/env.sh             # export the AGENTGUARD_*_PATH variables
cd ../AgentGuard
dotnet test AgentGuard.slnx        # the gated ONNX/PII E2E tests run instead of skipping
```

### LLM end-to-end tests

The LLM E2E tests run against any OpenAI-compatible endpoint and are skipped unless `OPENAI_BASE_URL` and `OPENAI_MODEL` are set. `OPENAI_API_KEY`, `OPENAI_MAX_TOKENS` (default 1000) and `OPENAI_TEMPERATURE` are optional; leave `OPENAI_TEMPERATURE` unset to use the model's default, since newer reasoning models reject an explicit value.


## Acknowledgements

- Prompt injection detection patterns and LLM prompt templates are informed by the [Arcanum Prompt Injection Taxonomy](https://github.com/Arcanum-Sec/arc_pi_taxonomy) by Jason Haddix / Arcanum Information Security (CC BY 4.0)

## License

This project is licensed under the MIT License - see [LICENSE](LICENSE) for details.
