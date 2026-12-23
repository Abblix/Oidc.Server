// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics;
using Abblix.AuthZen;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

// Section 10.1.3: the identifier names one request.
public sealed class AuthZenCallIdentifierTests
{
    private const string Permitted = """{"decision": true}""";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task EveryCallInOneActivity_HasAnIdentifierOfItsOwn()
    {
        var server = new ScriptedDecisionPoint().Answers(Permitted).Answers(Permitted);
        var client = server.Client();
        using var activity = new Activity("request").Start();

        await client.EvaluateAsync(SampleRequests.Evaluation, cancellationToken: Cancellation);
        await client.EvaluateAsync(SampleRequests.Evaluation, cancellationToken: Cancellation);

        var sent = server.Received.Select(one => one.RequestId).ToArray();
        Assert.Equal(2, sent.Distinct().Count());
        Assert.DoesNotContain(activity.Id, sent);
    }
}
