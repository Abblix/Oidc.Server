// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Time.Testing;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// The clock of a host whose requests may wait for the next second: it runs on while one does. A request has nothing
// to wait for before the server has read the sessions held, so until then the clock stands.
internal sealed class SecondsPassing(FakeTimeProvider clock) : DelegatingHandler
{
    private static readonly TimeSpan LongerThanAnAnswerTakes = TimeSpan.FromMilliseconds(200);

    private TaskCompletionSource _sessionsRead = new();

    public void SessionsRead() => _sessionsRead.TrySetResult();

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        _sessionsRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = base.SendAsync(request, cancellationToken);
        await Task.WhenAny(response, _sessionsRead.Task);

        while (await Task.WhenAny(response, Task.Delay(LongerThanAnAnswerTakes, cancellationToken)) != response)
            clock.Advance(TimeSpan.FromSeconds(1));

        return await response;
    }
}
