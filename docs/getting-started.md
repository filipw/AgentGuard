# Getting Started with AgentGuard

## Installation

```bash
dotnet add package AgentGuard --prerelease                 # core + offline PII + ONNX classifiers (bundled Defender model)
dotnet add package AgentGuard.AgentFramework --prerelease  # optional: MAF middleware + workflow guardrails
dotnet add package AgentGuard.AgentHooks --prerelease      # optional (preview): MAF agents enforced through Agent-Hooks
dotnet add package AgentGuard.Azure --prerelease           # optional: Azure AI Content Safety + Azure AI Language PII
dotnet add package AgentGuard.Hosting --prerelease         # optional: DI + config binding
dotnet add package AgentGuard.RemoteClassifier --prerelease # optional: remote ML classifier via HTTP
dotnet add package AgentGuard.RemotePii --prerelease       # optional: out-of-process PII detection via HTTP
```

The Defender prompt-injection model ships in the Kyoto package that `AgentGuard.Onnx` (and so `AgentGuard`) depends on - no download needed. The other ONNX models are optional downloads (see [`eng/MODELS.md`](../eng/MODELS.md)).

## Integration Tiers

AgentGuard supports three integration levels - pick the one that fits your architecture:

### 1. Standalone Pipeline

Lowest-level, framework-agnostic. You build a `GuardrailContext` manually and call `RunAsync`. Conversation history must be set explicitly via `context.Messages` if you want history-aware rules like topic boundary or LLM prompt injection to have full context.

```csharp
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Builders;
using AgentGuard.Core.Guardrails;
using AgentGuard.Onnx;
using Microsoft.Extensions.Logging.Abstractions;

var policy = new GuardrailPolicyBuilder()
    .UseDefaults()
    .Build();

var pipeline = new GuardrailPipeline(policy, NullLogger<GuardrailPipeline>.Instance);

// Pass conversation history so history-aware rules have context
var ctx = new GuardrailContext
{
    Text = userInput,
    Phase = GuardrailPhase.Input,
    Messages = conversationHistory  // IReadOnlyList<ChatMessage>
};

var result = await pipeline.RunAsync(ctx);

if (result.IsBlocked)
    Console.WriteLine($"Blocked: {result.BlockingResult!.Reason}");
else if (result.WasModified)
    Console.WriteLine($"Redacted: {result.FinalText}");
```

### 2. IChatClient Decorator

Wraps any `IChatClient` transparently - no framework required. Conversation history is propagated automatically from the `messages` argument you already pass to every `GetResponseAsync` call. Works with OpenAI, Azure OpenAI, Ollama, or any `Microsoft.Extensions.AI`-compatible client.

```csharp
using AgentGuard.Core.ChatClient;
using AgentGuard.Onnx;

// Wrap your existing IChatClient - one line, zero infrastructure changes
var guardedClient = chatClient.UseAgentGuard(g => g
    .UseDefaults()
    .EnforceTopicBoundaryWithLlm(chatClient, "billing", "returns"));

// Use exactly like a normal IChatClient - guardrails run transparently
// History in conversationHistory is automatically available to all rules
var response = await guardedClient.GetResponseAsync(conversationHistory);
```

Every message in the request is guarded, not only the last one, except system messages (the application's own prompt; pass `trustedRoles: []` to `UseAgentGuard` to check them too, or name other roles to skip) and assistant messages the decorator itself returned earlier, which are the model's own answers coming back as history. The newest user message is always evaluated; any other message reuses the verdict already reached for identical text (from a bounded cache) or, on a miss, is judged against the conversation as it stood (verdicts are not reused when a rule is gated with `.When()` / `.Unless()`, and one from an evaluation in which a rule failed is not kept). Another message the policy blocks is replaced with `ChatMessageGuard.RemovedMessagePlaceholder`, and only a block of the newest user message blocks the call. With `GuardToolResults()` in the policy, the tool results in the request are checked as well: a blocked one is replaced with `ChatMessageGuard.BlockedToolResultPlaceholder`, a sanitized one substituted. Output guardrails evaluate each assistant message of the response (streamed responses too), and its tool calls and tool results together with the final text. The reasoning of each assistant message goes through the output rules separately: a rewrite replaces it and a block removes it, without blocking the answer. Rewrites keep images, attachments, tool calls, encrypted reasoning and metadata.

Streaming is also supported - input guardrails run before the stream starts. By default output guardrails evaluate the buffered full response before chunks are forwarded to the caller; a policy with `UseProgressiveStreaming()` streams answer tokens immediately and emits retraction/replacement events instead, holding tool calls, reasoning and other non-text content back until the final check.

To have tool-call guardrails vet each model turn before its tool calls run, place the decorator inside the `FunctionInvokingChatClient` (add it after `UseFunctionInvocation()` on a `ChatClientBuilder` - see [Tool Call Guardrails](../README.md#tool-call-guardrails)). Wrapped around it, the decorator sees tool calls only after they have run.

### 3. Microsoft Agent Framework Middleware

Deepest integration. Add as a pipeline stage via `UseAgentGuard()` on `AIAgentBuilder`. Conversation history flows from the MAF `messages` parameter automatically; in a run with a session that uses the default in-memory history provider, output rules and re-ask also get the session's earlier turns as context.

```csharp
using AgentGuard.AgentFramework;
using AgentGuard.Onnx;

var guardedAgent = agent
    .AsBuilder()
    .UseAgentGuard(g => g
        .UseDefaults()
        .EnforceTopicBoundaryWithLlm(chatClient, "customer-support")
        .OnViolation(v => v.RejectWithMessage("I can only help with customer support topics."))
    )
    .Build();

// Use exactly like a normal AIAgent - guardrails run transparently on every call
var response = await guardedAgent.RunAsync(messages, session, options);
```

Supports both `RunAsync` and `RunStreamingAsync`, including progressive streaming with retraction events. Messages are guarded the same way as in the `IChatClient` decorator: every user message of the request, and each assistant message of the response.

`ChatClientAgent` saves its response to the session's chat history before this middleware sees it. With the default in-memory history provider, an output block or rewrite is applied to the stored response too, so the next turn doesn't replay what was blocked or redacted. When the output check ends without a verdict (a rule throws, the caller cancels), the stored response is replaced with a placeholder rather than left unjudged. Other history providers, service-side conversations and the agent's `AIContextProvider`s (memory) get the raw response; if that matters, also add `UseAgentGuard()` to the agent's `IChatClient`, which guards the response before the agent saves it. The same goes for conversation context: with those providers output rules see only the current run's messages, while the `IChatClient` decorator sees every request as the model does.

When the agent invokes functions through a `FunctionInvokingChatClient` (`ChatClientAgent` has one), `GuardToolCalls()` checks each call's arguments before the tool runs - a blocked call is never executed and the model receives `ToolResultMiddlewareOptions.BlockedToolCallPlaceholder` instead - and `GuardToolResults()` checks each tool result before the model sees it.

For an agent built from an `IChatClient`, `AsAIAgentWithAgentGuard()` from the `AgentGuard.AgentHooks` preview package is the stricter alternative: it enforces the policy through Agent-Hooks interception points, before and after each model call and tool call, and the agent saves nothing to its history until the output verdict. See [Agent-Hooks Enforcement](agent-hooks.md).

## How It Works

1. **Input guardrails** - injection check, PII redaction, topic enforcement, token limits
2. **Agent / LLM runs** - processes the (potentially modified) input
3. **Output guardrails** - content safety, PII in responses, output validation

If an input rule blocks, the agent never runs; if an output rule blocks, the response is replaced. Either way the user gets a configurable rejection message (`OnViolation(...)`).

## Available Rules

| Rule | Phase | Order | Package |
|------|-------|-------|---------|
| `NormalizeInput()` | Input | 5 | Core |
| `GuardRetrieval()` | Input | 8 | Core |
| `BlockPromptInjection()` | Input | 10 | Core |
| `BlockPromptInjectionWithDefender()` | Input | 11 | Onnx |
| `BlockPromptInjectionWithDeberta()` | Input | 12 | Onnx (optional download) |
| `BlockPromptInjectionWithPIGuard()` | Input | 12 | Onnx (optional download) |
| `BlockPromptInjectionWithRemoteClassifier()` | Input | 13 | RemoteClassifier |
| `BlockPromptInjectionWithAzurePromptShield()` | Input | 14 | Azure |
| `BlockPromptInjectionWithLlm()` | Input | 15 | Core |
| `RedactPii()` | Both | 20 | Pii |
| `RedactPiiWithNer()` | Both | 20 | Onnx (the PII rule plus GLiNER NER, optional download) |
| `RedactPiiWithRemote()` | Both | 20 | RemotePii (the PII rule plus an out-of-process detector) |
| `RedactPiiWithAzure()` | Both | 20 | Azure (the PII rule plus Azure AI Language) |
| `DetectSecrets()` | Both | 22 | Core |
| `DetectPIIWithLlm()` | Both | 25 | Core |
| `EnforceTopicBoundaryWithLlm()` | Input | 35 | Core |
| `LimitInputTokens()` / `LimitOutputTokens()` | Input/Output | 40 | Core |
| `GuardToolCalls()` | Output | 45 | Core |
| `GuardToolResults()` | Output | 47 | Core |
| `BlockHarmfulContent()` | Both | 50 | Core + Azure |
| `BlockUnsafeContentWithOpir()` | Input | 50 | Onnx (optional download) |
| `EnforceOutputPolicy()` | Output | 55 | Core |
| `CheckGroundedness()` | Output | 65 | Core |
| `CheckCopyright()` | Output | 75 | Core |
| `BlockProtectedMaterialWithAzure()` | Output | 76 | Azure |
| `ValidateInput()` / `ValidateOutput()` | Input/Output | 100 | Core |

`RedactPii()`, `RedactPiiWithNer()`, `RedactPiiWithRemote()` and `RedactPiiWithAzure()` each add one order-20 PII rule. The last three run the same offline recognizers as `RedactPii()` plus their own detector, so use one of them in place of `RedactPii()` rather than alongside it.

## Workflow Guardrails

For MAF workflows with multiple `Executor` steps, use `AgentGuard.AgentFramework` to apply guardrails at step boundaries:

```csharp
using AgentGuard.AgentFramework.Workflows;

var guardedExecutor = myExecutor.WithGuardrails(b => b
    .BlockPromptInjection()
    .RedactPii());

try
{
    await guardedExecutor.HandleAsync(input, workflowContext);
}
catch (GuardrailViolationException ex)
{
    // Guardrail blocked - ex.Phase, ex.ExecutorId, ex.ViolationResult
}
```

## Re-ask / Self-healing (Experimental)

> **Note:** This feature is experimental. Re-ask runs in `GuardrailPipeline`, which also serves the
> default buffer-then-release streaming mode; progressive streaming does not re-ask.

When output guardrails block a response, you can opt in to re-ask: the pipeline re-prompts the LLM with the failure reason and re-evaluates all output rules on the new response.

```csharp
var policy = new GuardrailPolicyBuilder()
    .EnforceOutputPolicy(chatClient, "Never recommend competitors")
    .CheckGroundedness(chatClient)
    .EnableReask(chatClient, o =>
    {
        o.MaxAttempts = 2;           // retry up to 2 times (default: 1)
        o.IncludeBlockedResponse = true; // show LLM what to avoid (default: true)
    })
    .Build();

var pipeline = new GuardrailPipeline(policy, NullLogger<GuardrailPipeline>.Instance);

var result = await pipeline.RunAsync(outputContext);

if (result.WasReasked)
    Console.WriteLine($"Self-healed after {result.ReaskAttemptsUsed} attempt(s)");
```

A successful re-ask returns an unblocked result whose `FinalText` is the new answer, and `WasModified` is true whenever that differs from the text that went in. The `IChatClient` decorator, the MAF middleware and workflow executors send that answer in place of the blocked response. When every attempt is blocked, the result stays blocked (`WasReasked` is still true).

Re-ask only triggers for output-phase blocks - input guardrails always short-circuit immediately.

## Observability (OpenTelemetry)

AgentGuard emits OpenTelemetry-compatible spans and metrics out of the box. Register the `ActivitySource` and `Meter` with your OTel pipeline:

```csharp
using AgentGuard.Hosting;

builder.Services.AddOpenTelemetry()
    .WithTracing(t => t.AddAgentGuardInstrumentation())
    .WithMetrics(m => m.AddAgentGuardInstrumentation());
```

Or without the Hosting package:

```csharp
builder.Services.AddOpenTelemetry()
    .WithTracing(t => t.AddSource("AgentGuard"))
    .WithMetrics(m => m.AddMeter("AgentGuard"));
```

Every pipeline run, rule evaluation, re-ask attempt, and streaming retraction is traced. See the [Observability docs](observability.md) for the full span and metric reference.

## Next Steps

- [Rule Reference](rules-reference.md) - every option for every built-in rule
- [Custom Rules Guide](custom-rules.md) - build your own rules
- [Configuration](configuration.md) - DI, named policies
- [Observability](observability.md) - spans, metrics, and sensitive data
- [Azure Integration](azure-integration.md) - production content safety
- [Remote PII Detection](remote-pii.md) - out-of-process and Azure AI Language PII detectors
- [Agent-Hooks Enforcement](agent-hooks.md) - a policy enforced at every Agent-Hooks interception point of a MAF agent (preview)
