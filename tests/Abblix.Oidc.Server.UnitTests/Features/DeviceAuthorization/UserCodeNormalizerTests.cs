// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DeviceAuthorization;

// RFC 8628 section 6.1: strip punctuation and characters outside the alphabet; fold case only if it is single-case.
public class UserCodeNormalizerTests
{
    private const string Consonants = "BCDFGHJKLMNPQRSTVWXZ";
    private const string Digits = "0123456789";

    [Theory]
    [InlineData(Consonants, "wdjb-mjht", "WDJBMJHT")]
    [InlineData(Consonants, "WDJB-MJHT", "WDJBMJHT")]
    [InlineData(Consonants, " wdjb mjht ", "WDJBMJHT")]
    [InlineData(Digits, "019-450-730", "019450730")]
    [InlineData(Digits, "019 450 730", "019450730")]
    public void Normalize_StripsPunctuationAndFoldsCaseForSingleCaseAlphabets(
        string alphabet, string input, string expected)
    {
        var normalizer = CreateNormalizer(alphabet);

        Assert.Equal(expected, normalizer.Normalize(input));
    }

    [Fact]
    public void Normalize_DoesNotFoldCase_ForMixedCaseAlphabet()
    {
        // A mixed-case alphabet distinguishes 'a' from 'A'; folding would collapse them, so the
        // normalizer must preserve case and only drop characters outside the set.
        var normalizer = CreateNormalizer("aB");

        Assert.Equal("aB", normalizer.Normalize("a-B"));
        Assert.Equal("a", normalizer.Normalize("A-a-b"));
    }

    private static UserCodeNormalizer CreateNormalizer(string alphabet) => new(
        Options.Create(new OidcOptions
        {
            DeviceAuthorization = new DeviceAuthorizationOptions
            {
                CodeLifetime = TimeSpan.FromMinutes(5),
                PollingInterval = TimeSpan.FromSeconds(5),
                DeviceCodeLength = 32,
                UserCodeLength = 8,
                VerificationUri = new Uri("https://auth.example.com/device"),
                UserCodeAlphabet = alphabet,
            },
        }));
}
