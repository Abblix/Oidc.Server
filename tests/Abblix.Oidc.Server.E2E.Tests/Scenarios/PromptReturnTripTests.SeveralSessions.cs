// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Microsoft.AspNetCore.WebUtilities;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class PromptReturnTripTests
{
    [Fact]
    public async Task PromptSelectAccount_RightAfterASignIn_GoesOnWithTheAccountPicked()
    {
        var (client, endUser, _, host) = StartHoldingSessions();
        using var _ = host;
        endUser.SignIn("first", authenticate: true);
        endUser.SignIn("second", authenticate: true);
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.SelectAccount, out var verifier)));

        var code = await WalkPagesAsync(
            client, discovery, sentTo,
            (AccountSelectionPath, () => endUser.SignIn("first", authenticate: false)));

        Assert.Equal("first", await SubjectOfCodeAsync(client, discovery, code, verifier));
    }

    [Theory]
    [InlineData("first")]
    [InlineData("second")]
    public async Task PromptSelectAccountLogin_RightAfterASignIn_LogsInTheAccountPicked(string picked)
    {
        var (client, endUser, _, host) = StartHoldingSessions();
        using var _ = host;
        endUser.SignIn("first", authenticate: true);
        endUser.SignIn("second", authenticate: true);
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint,
            AuthorizeParameters($"{Prompts.SelectAccount} {Prompts.Login}", out var verifier)));

        var code = await WalkPagesAsync(
            client, discovery, TestConstants.ConfidentialClientId, sentTo, returnWithoutAnswerFirst: false,
            (AccountSelectionPath, () => endUser.SignIn(picked, authenticate: false)),
            (LoginPath, () => endUser.SignIn(picked, authenticate: true)));

        Assert.Equal(picked, await SubjectOfCodeAsync(client, discovery, code, verifier));
    }

    // What the host already holds does not answer the page, though written within the second the page is asked in, or
    // rounded up to the next one.
    [Theory]
    [InlineData(Prompts.SelectAccount, AccountSelectionPath, false)]
    [InlineData(Prompts.Login, LoginPath, false)]
    [InlineData(Prompts.Create, RegistrationPath, false)]
    [InlineData(Prompts.Consent, ConsentPath, false)]
    [InlineData(Prompts.SelectAccount, AccountSelectionPath, true)]
    [InlineData(Prompts.Login, LoginPath, true)]
    [InlineData(Prompts.Create, RegistrationPath, true)]
    [InlineData(Prompts.Consent, ConsentPath, true)]
    public async Task Prompt_RightAfterItsAnswerWasGivenElsewhere_StillWaitsForItsPage(
        string prompt, string page, bool hostRoundsToTheSecond)
    {
        var (client, endUser, consents, host) = StartHoldingSessions();
        using var _ = host;
        endUser.RoundsToTheSecond = consents.RoundsToTheSecond = hostRoundsToTheSecond;
        endUser.SignIn("held", authenticate: true);
        consents.GiveWithoutDelay();
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters(prompt)));

        await WalkPagesAsync(
            client, discovery, sentTo,
            (page, () =>
            {
                endUser.SignIn("held", authenticate: true);
                consents.Give();
            }));
    }

    // A page may answer by itself, with nothing asked of the end user and in no time.
    [Theory]
    [InlineData(Prompts.SelectAccount, AccountSelectionPath)]
    [InlineData(Prompts.Login, LoginPath)]
    [InlineData(Prompts.Create, RegistrationPath)]
    [InlineData(Prompts.Consent, ConsentPath)]
    public async Task Prompt_AnsweredAtOnceRightAfterAnEarlierAnswer_IssuesCode(string prompt, string page)
    {
        var (client, endUser, consents, host) = StartHoldingSessions();
        using var _ = host;
        endUser.SignIn("held", authenticate: true);
        consents.GiveWithoutDelay();
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters(prompt)));

        await WalkPagesAsync(
            client, discovery, TestConstants.ConfidentialClientId, sentTo, returnWithoutAnswerFirst: false,
            (page, () =>
            {
                endUser.SignIn("held", authenticate: true, withoutDelay: true);
                consents.GiveWithoutDelay();
            }));
    }

    [Theory]
    [InlineData(Prompts.SelectAccount, AccountSelectionPath)]
    [InlineData(Prompts.Login, LoginPath)]
    [InlineData(Prompts.Create, RegistrationPath)]
    public async Task Prompt_AnsweredAtOnceWithNoEarlierSession_IssuesCode(string prompt, string page)
    {
        var (client, endUser, _, host) = StartHoldingSessions();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters(prompt)));

        await WalkPagesAsync(
            client, discovery, TestConstants.ConfidentialClientId, sentTo, returnWithoutAnswerFirst: false,
            (page, () => endUser.SignIn("created", authenticate: true, withoutDelay: true)));
    }
}
