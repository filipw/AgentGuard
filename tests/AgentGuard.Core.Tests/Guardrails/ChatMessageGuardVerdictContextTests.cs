using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Guardrails;
using FluentAssertions;
using Microsoft.Extensions.AI;
using Xunit;

namespace AgentGuard.Core.Tests.Guardrails;

// a verdict reached on a text in one conversation must not decide the same words in another
public class ChatMessageGuardVerdictContextTests
{
    // blocks an answer to an off-topic question, the way a topic judge reads "yes" by what came before
    private sealed class ContextRule : IGuardrailRule
    {
        public int Evaluations { get; private set; }

        public string Name => "context";

        public GuardrailPhase Phase => GuardrailPhase.Input;

        public int Order => 50;

        public ValueTask<GuardrailResult> EvaluateAsync(GuardrailContext context, CancellationToken cancellationToken = default)
        {
            Evaluations++;
            var offTopic = context.Messages?.Any(m => m.Text.Contains("casino", StringComparison.Ordinal)) == true;
            return ValueTask.FromResult(offTopic && context.Text == "yes" ? GuardrailResult.Blocked("off topic") : GuardrailResult.Passed());
        }
    }

    [Fact]
    public async Task ShouldNotApplyAVerdictFromAnotherConversation_ToTheSameText()
    {
        var guard = new ChatMessageGuard(new GuardrailPolicy("t", [new ContextRule()]));

        // an attacker has "yes" blocked in a conversation of their own
        ChatMessage[] attacker =
        [
            new(ChatRole.User, "Shall we talk about the casino?"),
            new(ChatRole.Assistant, "I can only help with billing."),
            new(ChatRole.User, "yes"),
        ];
        (await guard.GuardInputAsync(attacker)).IsBlocked.Should().BeTrue();

        ChatMessage[] someoneElse =
        [
            new(ChatRole.User, "Can you resend my invoice?"),
            new(ChatRole.Assistant, "To the address on file?"),
            new(ChatRole.User, "yes"),
            new(ChatRole.Assistant, "Done."),
            new(ChatRole.User, "Thanks."),
        ];

        var result = await guard.GuardInputAsync(someoneElse);

        result.IsBlocked.Should().BeFalse();
        result.Messages[2].Text.Should().Be("yes");
    }

    [Fact]
    public async Task ShouldReuseVerdicts_WhenTheSameConversationComesBackAsHistory()
    {
        var rule = new ContextRule();
        var guard = new ChatMessageGuard(new GuardrailPolicy("t", [rule]));

        List<ChatMessage> conversation =
        [
            new(ChatRole.User, "Can you resend my invoice?"),
            new(ChatRole.Assistant, "To the address on file?"),
            new(ChatRole.User, "yes"),
        ];
        await guard.GuardInputAsync(conversation);
        var afterFirstTurn = rule.Evaluations;

        conversation.Add(new(ChatRole.Assistant, "Done."));
        conversation.Add(new(ChatRole.User, "Thanks."));
        await guard.GuardInputAsync(conversation);

        // only the two new messages are judged
        (rule.Evaluations - afterFirstTurn).Should().Be(2);
    }

    [Fact]
    public async Task ShouldKeepVerdicts_WhenTheHostTrimsTheOldestTurns()
    {
        var rule = new ContextRule();
        var guard = new ChatMessageGuard(new GuardrailPolicy("t", [rule]));

        var conversation = Enumerable.Range(0, 12)
            .Select(i => new ChatMessage(i % 2 == 0 ? ChatRole.User : ChatRole.Assistant, $"message {i}"))
            .ToList();
        await guard.GuardInputAsync(conversation);
        var afterFirstTurn = rule.Evaluations;

        // a sliding window: the two oldest messages go, nothing is added
        await guard.GuardInputAsync(conversation.Skip(2).ToList());

        // only the messages that lost part of their nearest context are judged again
        (rule.Evaluations - afterFirstTurn).Should().BeLessThanOrEqualTo(5);
    }
}
