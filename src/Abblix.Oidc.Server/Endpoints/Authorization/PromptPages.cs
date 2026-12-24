// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server


namespace Abblix.Oidc.Server.Endpoints.Authorization;

/// <summary>
/// The pages the server sends the end user to for a request, named by their <c>prompt</c> value, each answered once:
/// the server stamps the request when it sends the end user to a page, and a page is answered by what the host wrote
/// since that stamp.
/// </summary>
internal static class PromptPages
{
    /// <summary>
    /// Whether <paramref name="model"/> asks for <paramref name="prompt"/>.
    /// </summary>
    public static bool Asks(Model.AuthorizationRequest model, string prompt)
        => model.Prompt?.Contains(prompt, StringComparer.Ordinal) is true;

    /// <summary>
    /// The request sent to the page of <paramref name="prompts"/>, stamped so that only what the host writes from then
    /// on answers it.
    /// </summary>
    /// <remarks>
    /// Moments are compared to the second, so while the host already holds an answer the stamp would let through, as
    /// <paramref name="answeredAlready"/> tells, the end user is not sent before the next second begins. A host rounding
    /// its moments may hold the second after that too, and the wait goes no further.
    /// </remarks>
    public static async Task<Model.AuthorizationRequest> SentToAsync(
        Model.AuthorizationRequest model,
        TimeProvider clock,
        Func<Model.AuthorizationRequest, string, bool> answeredAlready,
        params string[] prompts)
    {
        var sentAt = clock.GetUtcNow();
        var nextSecond = DateTimeOffset.FromUnixTimeSeconds(sentAt.ToUnixTimeSeconds() + 1);

        foreach (var later in new[] { nextSecond, nextSecond.AddSeconds(1) })
        {
            if (!Array.Exists(prompts, prompt => answeredAlready(Stamped(model, prompt, sentAt), prompt)))
                break;

            // A timer drops what is less than a millisecond, and would end before that second begins
            await Task.Delay(TimeSpan.FromMilliseconds(Math.Ceiling((later - sentAt).TotalMilliseconds)), clock);
            sentAt = later;
        }

        return prompts.Aggregate(model, (sent, prompt) => Stamped(sent, prompt, sentAt));
    }

    private static Model.AuthorizationRequest Stamped(Model.AuthorizationRequest model, string prompt, DateTimeOffset now)
    {
        var prompted = new Dictionary<string, DateTimeOffset>(model.Prompted ?? new Dictionary<string, DateTimeOffset>())
        {
            [prompt] = now,
        };
        return model with { Prompted = prompted };
    }

    /// <summary>
    /// The request once account creation is answered. The registration page stands for the login and the selection page
    /// too, so they are stamped with the moment it was shown, and from then on those two alone are judged. A selection
    /// the client asked for stays to come when no session passed (<paramref name="chosen"/>).
    /// </summary>
    public static Model.AuthorizationRequest CreationAnswered(Model.AuthorizationRequest model, bool chosen)
    {
        var shownAt = model.Prompted![Prompts.Create];
        var stamped = Stamped(model, Prompts.Login, shownAt);
        return chosen || !Asks(model, Prompts.SelectAccount) ? Stamped(stamped, Prompts.SelectAccount, shownAt) : stamped;
    }

    /// <summary>
    /// Whether a request asking for account creation has had it answered: only then is its login stamped.
    /// </summary>
    public static bool IsCreationAnswered(Model.AuthorizationRequest model)
        => model.Prompted?.ContainsKey(Prompts.Login) is true;

    /// <summary>
    /// Whether <paramref name="writtenAt"/>, the moment the host wrote what answers the page of
    /// <paramref name="prompt"/>, comes after the server sent the end user to that page.
    /// </summary>
    /// <remarks>
    /// The host's moments are kept to the second, as an authentication time is, so the comparison is too.
    /// </remarks>
    public static bool AnsweredBy(Model.AuthorizationRequest model, string prompt, DateTimeOffset? writtenAt)
        => model.Prompted?.TryGetValue(prompt, out var sentAt) is true &&
           writtenAt is { } written &&
           sentAt.ToUnixTimeSeconds() <= written.ToUnixTimeSeconds();
}
