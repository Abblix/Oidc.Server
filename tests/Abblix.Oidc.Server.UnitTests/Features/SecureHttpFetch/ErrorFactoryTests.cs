// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.SecureHttpFetch;

public class ErrorFactoryTests
{
    [Fact]
    public void InvalidClientMetadata_WithValidDescription_ShouldCreateError()
    {
        var description = "Unable to fetch content";

        var error = ErrorFactory.InvalidClientMetadata(description);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        Assert.Equal(description, error.ErrorDescription);
    }

    [Fact]
    public void InvalidClientMetadata_WithEmptyDescription_ShouldCreateError()
    {
        var description = string.Empty;

        var error = ErrorFactory.InvalidClientMetadata(description);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        Assert.Equal(string.Empty, error.ErrorDescription);
    }

    [Fact]
    public void InvalidClientMetadata_WithLongDescription_ShouldCreateError()
    {
        var description = new string('a', 1000);

        var error = ErrorFactory.InvalidClientMetadata(description);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        Assert.Equal(1000, error.ErrorDescription.Length);
    }

    [Fact]
    public void InvalidClientMetadata_WithSpecialCharacters_ShouldCreateError()
    {
        var description = "Error with \"quotes\", newlines\n and special chars: <>&";

        var error = ErrorFactory.InvalidClientMetadata(description);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        Assert.Contains("quotes", error.ErrorDescription);
        Assert.Contains("special chars", error.ErrorDescription);
    }

    [Fact]
    public void InvalidClientMetadata_ShouldAlwaysUseCorrectErrorCode()
    {
        var error1 = ErrorFactory.InvalidClientMetadata("Test 1");
        var error2 = ErrorFactory.InvalidClientMetadata("Test 2");
        var error3 = ErrorFactory.InvalidClientMetadata("Test 3");

        Assert.Equal(ErrorCodes.InvalidClientMetadata, error1.Error);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error2.Error);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error3.Error);
    }

    [Fact]
    public void InvalidClientMetadata_MultipleCalls_ShouldCreateIndependentInstances()
    {
        var error1 = ErrorFactory.InvalidClientMetadata("First error");
        var error2 = ErrorFactory.InvalidClientMetadata("Second error");

        Assert.NotSame(error1, error2);
        Assert.Equal("First error", error1.ErrorDescription);
        Assert.Equal("Second error", error2.ErrorDescription);
    }
}
