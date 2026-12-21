// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientInformation;

public sealed class RequestScopedClientInfoProviderTests
{
    private const string ClientId = "https://client.example.com/metadata.json";

    private static readonly TenantDefinition Tenant = new TestIssuer().ToTenant();

    private readonly Mock<IClientInfoProvider> _store = new(MockBehavior.Strict);

    private void Answer(Result<ClientInfo, ClientAbsence> answer)
        => _store.Setup(store => store.FindClientAsync(TestTenant.Matched, ClientId)).ReturnsAsync(answer);

    public static TheoryData<int> Answers => [0, 1, 2, 3];

    private static Result<ClientInfo, ClientAbsence> AnswerAt(int index) => index switch
    {
        0 => new ClientInfo(ClientId),
        1 => ClientAbsence.Unknown,
        2 => ClientAbsence.Refused,
        3 => ClientAbsence.TemporarilyUnavailable,
        _ => throw new System.ArgumentOutOfRangeException(nameof(index), index, null),
    };

    [Theory]
    [MemberData(nameof(Answers))]
    public async Task EveryStepOfOneRequest_GetsTheFirstAnswer_AskedOnce(int index)
    {
        var answer = AnswerAt(index);
        Answer(answer);
        var clients = new RequestScopedClientInfoProvider(_store.Object);

        for (var step = 0; step < 3; step++)
            Assert.Equal(answer, await clients.FindClientAsync(Tenant, ClientId));

        _store.Verify(store => store.FindClientAsync(TestTenant.Matched, ClientId), Times.Once);
    }

    [Theory]
    [MemberData(nameof(Answers))]
    public async Task TheNextRequest_AsksAgain(int index)
    {
        Answer(AnswerAt(index));

        await new RequestScopedClientInfoProvider(_store.Object).FindClientAsync(Tenant, ClientId);
        await new RequestScopedClientInfoProvider(_store.Object).FindClientAsync(Tenant, ClientId);

        _store.Verify(store => store.FindClientAsync(TestTenant.Matched, ClientId), Times.Exactly(2));
    }

    [Theory]
    [MemberData(nameof(Answers))]
    public async Task TheUnavailableClientRefusal_FollowsOnlyATemporarilyUnavailableAnswer(int index)
    {
        Answer(AnswerAt(index));
        _store
            .Setup(store => store.FindClientAsync(TestTenant.Matched, "other"))
            .ReturnsAsync(ClientAbsence.Unknown);
        var clients = new RequestScopedClientInfoProvider(_store.Object);

        Assert.Null(clients.UnavailableClientRefusal());
        await clients.FindClientAsync(Tenant, "other");
        await clients.FindClientAsync(Tenant, ClientId);

        Assert.Equal(index == 3, clients.UnavailableClientRefusal() is not null);
    }

    // RFC 6749 section 5.2: a request using two authentication methods stays invalid_request whatever else it met.
    [Theory]
    [MemberData(nameof(Answers))]
    public async Task ARefusal_IsTheUnavailableClientRefusal_OnlyAfterATemporarilyUnavailableAnswer(int index)
    {
        Answer(AnswerAt(index));
        var clients = new RequestScopedClientInfoProvider(_store.Object);
        await clients.FindClientAsync(Tenant, ClientId);
        var refusal = new OidcError(ErrorCodes.InvalidGrant, "refused");
        var moreThanOneMethod = new MoreThanOneClientAuthenticationMethodError("two methods");

        Assert.Equal(index == 3, clients.RefusalOf(refusal) is ClientTemporarilyUnavailableError);
        Assert.Same(moreThanOneMethod, clients.RefusalOf(moreThanOneMethod));
    }

    // A success-shaped refusal is one answered with success, such as a token reported inactive.
    [Theory]
    [MemberData(nameof(Answers))]
    public async Task ASuccessShapedRefusal_IsTheUnavailableClientRefusal_OnlyAfterATemporarilyUnavailableAnswer(int index)
    {
        Answer(AnswerAt(index));
        var clients = new RequestScopedClientInfoProvider(_store.Object);
        await clients.FindClientAsync(Tenant, ClientId);

        var answer = clients.AnswerOf("inactive");

        Assert.Equal(index == 3, answer.TryGetFailure(out var instead) && instead is ClientTemporarilyUnavailableError);
        Assert.Equal(index != 3, answer.TryGetSuccess(out var kept) && kept == "inactive");
    }
}
