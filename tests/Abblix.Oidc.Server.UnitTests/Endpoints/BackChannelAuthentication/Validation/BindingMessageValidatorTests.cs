// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

// CIBA Core 1.0 section 7.1: binding_message SHOULD be short, of a limited set of plain text characters.
// Section 13 answers an unacceptable one with invalid_binding_message.
public class BindingMessageValidatorTests
{
    // An emoji outside the Basic Multilingual Plane: one code point, two UTF-16 code units.
    private const string Emoji = "\U0001F600";

    private static readonly int DefaultMaximum = new BackChannelAuthenticationOptions().MaximumBindingMessageLength;

    private static Task<OidcError?> ValidateAsync(string? bindingMessage, int? maximumLength = null)
    {
        var options = new OidcOptions();
        if (maximumLength is { } length)
            options.BackChannelAuthentication.MaximumBindingMessageLength = length;

        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest { Scope = [TestConstants.DefaultScope], BindingMessage = bindingMessage },
            new ClientRequest { ClientId = TestConstants.DefaultClientId })
        {
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        };

        return new BindingMessageValidator(Options.Create(options)).ValidateAsync(SingleIssuer.Tenant, context);
    }

    // The OIDF suite's message begins with an emoji, so modifiers (Sk) and variation selectors (Mn) must pass.
    [Theory]
    [InlineData(null)]
    [InlineData("W4SCT")]
    [InlineData("Approve payment 1234")]
    [InlineData("1234 👍🏿 品川")]
    [InlineData("\u2764\uFE0F")]
    [InlineData("Подтвердите вход")]
    [InlineData("تأكيد الدفع")]
    [InlineData("Approve " + Emoji)]
    public async Task AShortPlainTextMessage_IsAccepted(string? bindingMessage)
    {
        Assert.Null(await ValidateAsync(bindingMessage));
    }

    [Fact]
    public async Task TheLength_IsCountedInCodePoints()
    {
        var longest = string.Concat(Enumerable.Repeat(Emoji, DefaultMaximum));

        Assert.Null(await ValidateAsync(longest));
        Assert.Equal(ErrorCodes.InvalidBindingMessage, (await ValidateAsync(longest + Emoji))?.Error);
    }

    [Fact]
    public async Task AMessageLongerThanTheHostsMaximum_IsRefused()
    {
        Assert.Null(await ValidateAsync("12345", maximumLength: 5));
        Assert.Equal(ErrorCodes.InvalidBindingMessage, (await ValidateAsync("123456", maximumLength: 5))?.Error);
    }

    // A category that may make a device show text other than the one sent is refused.
    [Theory]
    [InlineData("Approve\npayment")]
    [InlineData("Approve\tpayment")]
    [InlineData("\u0000")]
    [InlineData("Approve\u0085payment")]
    [InlineData("Pay \u202E0001")]
    [InlineData("Pay\u200B1234")]
    [InlineData("\U0001F468\u200D\U0001F469\u200D\U0001F467")]
    [InlineData("Approve \uE000")]
    [InlineData("Approve \U000F0000")]
    [InlineData("Approve \u0378")]
    [InlineData("Approve\u2028payment")]
    [InlineData("Approve\u2029payment")]
    public async Task AMessageCarryingACodePointThatIsNotPlainText_IsRefused(string bindingMessage)
    {
        Assert.Equal(ErrorCodes.InvalidBindingMessage, (await ValidateAsync(bindingMessage))?.Error);
    }

    // Built here rather than given as theory data: a string that is not valid UTF-16 does not survive
    // serialization.
    [Fact]
    public async Task AMessageCarryingAnUnpairedSurrogate_IsRefused()
    {
        Assert.Equal(ErrorCodes.InvalidBindingMessage, (await ValidateAsync("Approve " + (char)0xD83D))?.Error);
        Assert.Equal(ErrorCodes.InvalidBindingMessage, (await ValidateAsync((char)0xDC00 + " Approve"))?.Error);
    }
}
