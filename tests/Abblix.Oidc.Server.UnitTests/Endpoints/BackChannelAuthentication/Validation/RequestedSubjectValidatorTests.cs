// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

/// <summary>
/// A decoupled request naming <c>sub</c> in <c>claims</c> is judged when it arrives, before anybody is asked on a
/// device.
/// </summary>
public class RequestedSubjectValidatorTests
{
    [Theory]
    [InlineData("""{"id_token":{"sub":{"value":"alice"}}}""", null)]
    [InlineData("""{"id_token":{"sub":{"value":"alice","values":["bob","alice"]}}}""", null)]
    [InlineData("""{"id_token":{"sub":{"essential":true}}}""", null)]
    [InlineData("""{"id_token":{"sub":{"value":42}}}""", ErrorCodes.InvalidRequest)]
    [InlineData("""{"id_token":{"sub":{"values":[]}}}""", ErrorCodes.InvalidRequest)]
    [InlineData("""{"id_token":{"sub":{"value":"carol","values":["bob","alice"]}}}""", ErrorCodes.InvalidRequest)]
    public async Task QualifiersNoEndUserSatisfies_AreAnInvalidRequest(string claims, string? expected)
    {
        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest { Claims = JsonSerializer.Deserialize<RequestedClaims>(claims) },
            new ClientRequest());

        var error = await new RequestedSubjectValidator().ValidateAsync(context);

        Assert.Equal(expected, error?.Error);
    }
}
