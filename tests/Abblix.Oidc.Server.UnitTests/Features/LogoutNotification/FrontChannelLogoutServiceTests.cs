// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.LogoutNotification;

public class FrontChannelLogoutServiceTests
{
    private const string PostLogoutUri = "https://client.example.com/post-logout";
    private const string LogoutUri1 = "https://app1.example.com/logout";
    private const string LogoutUri2 = "https://app2.example.com/logout";

    private readonly FrontChannelLogoutService _service = new();

    [Fact]
    public void GetFrontChannelLogoutResponse_ContainsIframesForAllUris()
    {
        var uris = CreateLogoutUris();

        var response = _service.GetFrontChannelLogoutResponse(new Uri(PostLogoutUri), uris);

        Assert.Contains($"<iframe src=\"{LogoutUri1}\">", response.HtmlContent);
        Assert.Contains($"<iframe src=\"{LogoutUri2}\">", response.HtmlContent);
    }

    [Fact]
    public void GetFrontChannelLogoutResponse_WithoutPostLogoutUri_ScriptContainsNull()
    {
        var uris = CreateLogoutUris();

        var response = _service.GetFrontChannelLogoutResponse(null, uris);

        Assert.Contains("<script", response.HtmlContent);
        Assert.Contains("var postLogoutUri = null;", response.HtmlContent);
    }

    [Fact]
    public void GetFrontChannelLogoutResponse_IncludesPostLogoutUri()
    {
        var uris = CreateLogoutUris();

        var response = _service.GetFrontChannelLogoutResponse(new Uri(PostLogoutUri), uris);

        Assert.Contains(PostLogoutUri, response.HtmlContent);
    }

    [Fact]
    public void GetFrontChannelLogoutResponse_EncodesLogoutUrisForHtml()
    {
        var uris = new List<Uri> { new("https://app.example.com/logout?a=1&b=2") };

        var response = _service.GetFrontChannelLogoutResponse(new Uri(PostLogoutUri), uris);

        Assert.Contains("&amp;", response.HtmlContent);
        Assert.DoesNotContain("?a=1&b=2\"", response.HtmlContent);
    }

    [Fact]
    public void GetFrontChannelLogoutResponse_EncodesPostLogoutUriForJavaScript()
    {
        var uris = CreateLogoutUris();
        var postLogoutUri = new Uri("https://client.example.com/callback?state=abc\"def");

        var response = _service.GetFrontChannelLogoutResponse(postLogoutUri, uris);

        Assert.Contains("\\\"", response.HtmlContent);
        Assert.DoesNotContain("abc\"def", response.HtmlContent);
    }

    [Fact]
    public void GetFrontChannelLogoutResponse_FrameSourcesContainsAllOrigins()
    {
        var uris = CreateLogoutUris();

        var response = _service.GetFrontChannelLogoutResponse(new Uri(PostLogoutUri), uris);

        Assert.Contains("https://app1.example.com", response.FrameSources);
        Assert.Contains("https://app2.example.com", response.FrameSources);
    }

    [Fact]
    public void GetFrontChannelLogoutResponse_DeduplicatesOrigins()
    {
        var uris = new List<Uri>
        {
            new("https://app.example.com/logout1"),
            new("https://app.example.com/logout2"),
            new("https://other.example.com/logout"),
        };

        var response = _service.GetFrontChannelLogoutResponse(new Uri(PostLogoutUri), uris);

        Assert.Equal(2, response.FrameSources.Count);
        Assert.Contains("https://app.example.com", response.FrameSources);
        Assert.Contains("https://other.example.com", response.FrameSources);
    }

    [Fact]
    public void GetFrontChannelLogoutResponse_GeneratesValidBase64Nonce()
    {
        var uris = CreateLogoutUris();

        var response = _service.GetFrontChannelLogoutResponse(new Uri(PostLogoutUri), uris);

        Assert.NotEmpty(response.Nonce);
        Assert.True(IsValidBase64(response.Nonce), "Nonce should be valid Base64");
    }

    [Fact]
    public void GetFrontChannelLogoutResponse_GeneratesUniqueNoncePerCall()
    {
        var uris = CreateLogoutUris();

        var response1 = _service.GetFrontChannelLogoutResponse(new Uri(PostLogoutUri), uris);
        var response2 = _service.GetFrontChannelLogoutResponse(new Uri(PostLogoutUri), uris);

        Assert.NotEqual(response1.Nonce, response2.Nonce);
    }

    [Fact]
    public void GetFrontChannelLogoutResponse_HtmlContainsNonceInTags()
    {
        var uris = CreateLogoutUris();

        var response = _service.GetFrontChannelLogoutResponse(new Uri(PostLogoutUri), uris);

        Assert.Contains($"nonce=\"{response.Nonce}\"", response.HtmlContent);
    }

    private static List<Uri> CreateLogoutUris() =>
    [
        new(LogoutUri1),
        new(LogoutUri2),
    ];

    private static bool IsValidBase64(string value)
    {
        try
        {
            Convert.FromBase64String(value);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
