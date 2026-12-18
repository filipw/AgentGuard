using TasmanianDevil;
using TasmanianDevil.Anonymizer.Operators;

namespace AgentGuard.Pii;

/// <summary>
/// Copies a <see cref="PiiOptions"/> with a setting replaced. The options type is init-only, so a
/// changed copy has to name every property; a test checks that none is left out when the engine
/// package adds one.
/// </summary>
internal static class PiiOptionsCopy
{
    /// <summary>Returns <paramref name="source"/> with <see cref="PiiOptions.Entities"/> replaced.</summary>
    /// <param name="source">The options to copy.</param>
    /// <param name="entities">The entity types of the copy.</param>
    public static PiiOptions WithEntities(PiiOptions source, IReadOnlyList<string>? entities) =>
        Copy(source, entities, source.Operators, source.Replacement);

    /// <summary>
    /// Returns <paramref name="source"/> with its operators replaced: every entity type is anonymized
    /// by <paramref name="operators"/>, and <see cref="PiiOptions.Replacement"/> is cleared.
    /// </summary>
    /// <param name="source">The options to copy.</param>
    /// <param name="operators">The operators of the copy.</param>
    public static PiiOptions WithOperators(PiiOptions source, IReadOnlyDictionary<string, OperatorConfig> operators) =>
        Copy(source, source.Entities, operators, replacement: null);

    private static PiiOptions Copy(
        PiiOptions source,
        IReadOnlyList<string>? entities,
        IReadOnlyDictionary<string, OperatorConfig>? operators,
        string? replacement) => new()
    {
        Entities = entities,
        Operators = operators,
        Replacement = replacement,
        Language = source.Language,
        Countries = source.Countries,
        ContextMatchingMode = source.ContextMatchingMode,
        ScoreThreshold = source.ScoreThreshold,
        AllowList = source.AllowList,
        AllowListMatch = source.AllowListMatch,
        MergeEntitiesWithSpaces = source.MergeEntitiesWithSpaces,
    };
}
