// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Model;

/// <summary>
/// Reading what a <c>claims</c> request will accept: the end users for <c>sub</c>, and the authentication
/// levels for <c>acr</c>.
/// </summary>
public static class RequestedClaimsExtensions
{
    /// <summary>
    /// The end users this request will accept for <c>sub</c>: an empty array when it named none in
    /// particular, or a failure describing a qualifier that is malformed or that nobody can satisfy.
    /// </summary>
    /// <remarks>
    /// OpenID Connect Core 1.0 Section 3.1.2.2 names this and <c>id_token_hint</c> as two ways to make one
    /// request, so every endpoint accepting either has to read both the same way. Section 5.5.1 gives the
    /// qualifiers their meaning: <c>value</c> "requests that the Claim be returned with a particular value",
    /// <c>values</c> is "processed equivalently to a value request, except that a choice of acceptable Claim
    /// values is provided", and "if the Claim was <c>sub</c>, a mismatch MUST cause the authentication to
    /// fail".
    /// <para>
    /// Section 5.5.1 defines both qualifiers as OPTIONAL and says nothing about carrying them together, so a
    /// request doing so is read as stating both constraints: the subject has to be the one named by
    /// <c>value</c> AND one of those listed in <c>values</c>. Incompatible constraints leave nothing
    /// acceptable, which is the guaranteed mismatch that same section prescribes an outcome for - said
    /// here as a refusal naming the contradiction, rather than as a set that silently matches no session
    /// and sends the end user to authenticate for a request that can never be answered.
    /// </para>
    /// <para>
    /// Only the <c>id_token</c> member is read, deliberately. Section 3.1.2.2 scopes the requirement to a
    /// <c>sub</c> "requested with a specific value for the ID Token", and a <c>userinfo.sub</c> entry asks
    /// what the UserInfo response should contain rather than who the request is about - Section 5.5.1's
    /// mismatch rule then governs that response, not the authentication.
    /// </para>
    /// </remarks>
    public static Result<string[], string> RequestedSubjects(this RequestedClaims? claims)
    {
        if (claims?.IdToken is not { } requested ||
            !requested.TryGetValue(IanaClaimTypes.Sub, out var details) ||
            details is null)
            return Array.Empty<string>();

        return details.AcceptedValues(MalformedSubject, NoAcceptableSubject);
    }

    /// <summary>
    /// The authentication levels this request requires of the ID token: an empty array when it requires
    /// none, or a failure when its qualifiers name a level nobody can hold.
    /// </summary>
    /// <remarks>
    /// OpenID Connect Core 1.0 Section 5.5.1.1 conditions its rule on three things the request states: the
    /// <c>acr</c> claim is essential, it is asked of the ID token, and it carries "a value or values
    /// parameter requesting specific Authentication Context Class Reference values". Given those, the server
    /// "MUST return an acr Claim Value that matches one of the requested values", and "MUST treat that
    /// outcome as a failed authentication attempt" when it cannot. A fourth condition of that sentence, that
    /// the implementation supports the <c>claims</c> parameter, this server meets everywhere: its
    /// authorization metadata publishes <c>claims_parameter_supported</c> as true.
    /// <para>
    /// A voluntary <c>acr</c> is read as requiring nothing, which the same section says outright: the
    /// relying party "MAY request the acr Claim as a Voluntary Claim ... by not including
    /// <c>"essential": true</c>", and an unmet voluntary claim is not a failed authentication. So is an
    /// essential one naming no values: it accepts whatever the session holds.
    /// </para>
    /// <para>
    /// The two qualifiers bind together, as they do for <c>sub</c> above and for the same reason, and a
    /// request whose qualifiers accept no level at all - an empty choice, or a <c>value</c> outside its own
    /// <c>values</c> - is a failure rather than an empty set, because an empty set is how this answer says
    /// that nothing was required.
    /// </para>
    /// </remarks>
    public static Result<string[], string> RequiredAuthContextClassRefs(this RequestedClaims? claims)
    {
        if (claims?.IdToken is not { } requested ||
            !requested.TryGetValue(IanaClaimTypes.Acr, out var details) ||
            details is not { Essential: true })
            return Array.Empty<string>();

        return details.AcceptedValues(MalformedAcr, NoAcceptableAcr);
    }

    /// <summary>
    /// Whether an authentication at <paramref name="level"/> meets the <c>acr</c> this request requires of
    /// the ID token.
    /// </summary>
    /// <remarks>
    /// A requirement <see cref="RequiredAuthContextClassRefs"/> refuses names qualifiers no authentication
    /// could satisfy, which is unmet by construction. The levels themselves are compared by
    /// <see cref="AuthenticationLevels"/>, the rule every place judging a session's level shares.
    /// </remarks>
    public static bool AcceptsAuthenticationLevel(this RequestedClaims? claims, string? level)
        => claims.RequiredAuthContextClassRefs().TryGetSuccess(out var levels) &&
           AuthenticationLevels.Accept(levels, level);

    /// <summary>
    /// The refusal of a request <see cref="AsksForAValueThatCannotBeKept"/> holds for.
    /// </summary>
    internal const string ValueThatCannotBeKept =
        "A claim was requested with a value that repeats a member, nests too deeply or holds a number out of range";

    /// <summary>
    /// How many arrays and objects a requested value may nest in one another. A message the storage reads back holds a
    /// hundred nested ones (the default of Protocol Buffers), and each object of the value takes three of them.
    /// </summary>
    private const int DeepestNesting = 24;

    /// <summary>
    /// Whether this request asks a claim to have a value that cannot be stored with the request.
    /// </summary>
    /// <remarks>
    /// Such a value repeats a member of an object, holds a number beyond the range of <see cref="double"/>, or nests deeper than
    /// <see cref="DeepestNesting"/>. RFC 8259 says "The names within an object SHOULD be unique" (section 4) and lets an
    /// implementation limit the range of numbers (section 6) and the depth of nesting (section 9).
    /// </remarks>
    internal static bool AsksForAValueThatCannotBeKept(this RequestedClaims? claims)
        => new[] { claims?.UserInfo, claims?.IdToken }
            .SelectMany(requested => requested?.Values ?? Enumerable.Empty<RequestedClaimDetails?>())
            .SelectMany(details => (details?.Values ?? []).Append(details?.Value))
            .OfType<JsonElement>()
            .Any(value => !CanBeKept(value, DeepestNesting));

    private static bool CanBeKept(JsonElement value, int nesting)
        => value.ValueKind switch
        {
            JsonValueKind.Array => nesting > 0 && value.EnumerateArray().All(item => CanBeKept(item, nesting - 1)),
            JsonValueKind.Object => nesting > 0 && JsonMemberNames.FirstRepeated(value) is null &&
                                    value.EnumerateObject().All(member => CanBeKept(member.Value, nesting - 1)),
            JsonValueKind.Number => value.TryGetDouble(out var number) && double.IsFinite(number),
            _ => true,
        };

    /// <summary>
    /// The values a requested claim's qualifiers accept together, or a failure when one of them is malformed
    /// or the two leave nothing acceptable.
    /// </summary>
    /// <remarks>
    /// A helper parameterized by each public reader: the reader passes the refusals that are specific to its
    /// claim, and this reads the qualifiers and then combines them the same way for all of them.
    /// </remarks>
    /// <param name="details">The requested claim's qualifiers.</param>
    /// <param name="malformed">The refusal for a qualifier that is not a string.</param>
    /// <param name="noneAcceptable">The refusal for qualifiers nothing can satisfy.</param>
    private static Result<string[], string> AcceptedValues(
        this RequestedClaimDetails details,
        string malformed,
        string noneAcceptable)
        => TryReadQualifiers(details, out var value, out var values)
            ? Combined(value, values, noneAcceptable)
            : malformed;

    /// <summary>
    /// Reads both qualifiers of a requested claim, failing when either holds a value that is not a string.
    /// </summary>
    private static bool TryReadQualifiers(RequestedClaimDetails details, out string? value, out string[]? values)
    {
        value = null;
        values = null;
        if (details.Value is not null && !TryReadQualifier(details.Value, out value))
            return false;

        if (details.Values is not { } requestedValues)
            return true;

        var read = new string[requestedValues.Length];
        for (var i = 0; i < requestedValues.Length; i++)
        {
            if (!TryReadQualifier(requestedValues[i], out var qualifier))
                return false;

            read[i] = qualifier;
        }

        values = read;
        return true;
    }

    /// <summary>
    /// What <c>value</c> and <c>values</c> accept together: <c>value</c> AND one of <c>values</c>, each
    /// constraining only when present.
    /// </summary>
    private static Result<string[], string> Combined(string? value, string[]? values, string noneAcceptable)
        => (value, values) switch
        {
            (null, null) => Array.Empty<string>(),
            (null, []) => noneAcceptable,
            (null, { } many) => many,
            ({ } one, null) => new[] { one },
            ({ } one, { } many) => many.Contains(one, StringComparer.Ordinal)
                ? new[] { one }
                : noneAcceptable,
        };

    private const string MalformedAcr = "The acr claim was requested with a value that is not a string";

    private const string NoAcceptableAcr =
        "The acr claim was requested with qualifiers no authentication can satisfy";

    private const string MalformedSubject = "The sub claim was requested with a value that is not a string";

    private const string NoAcceptableSubject =
        "The sub claim was requested with qualifiers no end user can satisfy";

    /// <summary>
    /// Reads one qualifier of a requested claim, failing when it is not a string.
    /// </summary>
    /// <remarks>
    /// Two shapes arrive here because the same property carries both. A request read off the wire holds a
    /// <see cref="JsonElement"/>, since <see cref="RequestedClaimDetails.Value"/> is typed as
    /// <see cref="object"/> and that is what the JSON reader produces. A request retrieved by
    /// <c>request_uri</c> was round-tripped through the protobuf store, whose mapper turns a string value back
    /// into a <see cref="string"/>. Handling only the first would leave the requirement unenforced on exactly
    /// the pushed-request path, with nothing failing to say so.
    /// <para>
    /// Anything else is a malformed request rather than a subject nobody matches. Section 5.5.1 requires the
    /// qualifier to be "a valid value for the Claim being requested" and Section 2 makes <c>sub</c> a string,
    /// so a number or an object states a condition no end user could ever satisfy - which is worth saying
    /// outright instead of refusing as though nobody were logged in.
    /// </para>
    /// </remarks>
    private static bool TryReadQualifier(object? requested, [NotNullWhen(true)] out string? subject)
    {
        switch (requested)
        {
            case string text:
                subject = text;
                return true;

            case JsonElement { ValueKind: JsonValueKind.String } element:
                subject = element.GetString();
                return subject is not null;

            default:
                subject = null;
                return false;
        }
    }
}
