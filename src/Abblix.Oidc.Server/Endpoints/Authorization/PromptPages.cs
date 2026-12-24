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
    /// The request stamped as sending the end user to the page of <paramref name="prompt"/> at <paramref name="now"/>.
    /// </summary>
    public static Model.AuthorizationRequest Stamped(Model.AuthorizationRequest model, string prompt, DateTimeOffset now)
    {
        var prompted = new Dictionary<string, DateTimeOffset>(model.Prompted ?? new Dictionary<string, DateTimeOffset>())
        {
            [prompt] = now,
        };
        return model with { Prompted = prompted };
    }

    /// <summary>
    /// The request once account creation is answered. The registration page stands for the login and the selection page
    /// too, so they are stamped with the moment it was shown, and from then on the request is judged as one without
    /// creation. A selection the client asked for stays to come when no session passed (<paramref name="chosen"/>).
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
