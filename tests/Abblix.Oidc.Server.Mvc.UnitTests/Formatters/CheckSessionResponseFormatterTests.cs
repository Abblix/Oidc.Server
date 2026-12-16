// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text;
using System.Text.RegularExpressions;
using Abblix.Oidc.Server.Endpoints.CheckSession.Interfaces;
using Abblix.Oidc.Server.Mvc.Formatters;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Routing;

namespace Abblix.Oidc.Server.Mvc.UnitTests.Formatters;

public partial class CheckSessionResponseFormatterTests
{
    private const string CookieName = "test_session";
    private const string NoncePlaceholder = "{{nonce}}";

    [Fact]
    public async Task FormatResponseAsync_WhenExecuted_SetsCspHeader()
    {
        var formatter = new CheckSessionResponseFormatter();
        var response = CreateCheckSessionResponse();
        var actionResult = await formatter.FormatResponseAsync(response);
        var context = CreateActionContext();

        await actionResult.ExecuteResultAsync(context);

        Assert.True(context.HttpContext.Response.Headers.ContainsKey("Content-Security-Policy"));
    }

    [Fact]
    public async Task FormatResponseAsync_CspContainsDefaultSrcNone()
    {
        var formatter = new CheckSessionResponseFormatter();
        var response = CreateCheckSessionResponse();
        var actionResult = await formatter.FormatResponseAsync(response);
        var context = CreateActionContext();

        await actionResult.ExecuteResultAsync(context);

        var csp = context.HttpContext.Response.Headers["Content-Security-Policy"].ToString();
        Assert.Contains("default-src 'none'", csp);
    }

    [Fact]
    public async Task FormatResponseAsync_CspContainsScriptSrcWithNonce()
    {
        var formatter = new CheckSessionResponseFormatter();
        var response = CreateCheckSessionResponse();
        var actionResult = await formatter.FormatResponseAsync(response);
        var context = CreateActionContext();

        await actionResult.ExecuteResultAsync(context);

        var csp = context.HttpContext.Response.Headers["Content-Security-Policy"].ToString();
        Assert.Matches(ScriptSrcNoncePattern(), csp);
    }

    [Fact]
    public async Task FormatResponseAsync_NonceInCspMatchesNonceInHtml()
    {
        var htmlTemplate = $"<script nonce=\"{NoncePlaceholder}\">console.log('test');</script>";
        var formatter = new CheckSessionResponseFormatter();
        var response = new CheckSessionResponse(htmlTemplate, CookieName);
        var actionResult = await formatter.FormatResponseAsync(response);
        var context = CreateActionContext();

        await actionResult.ExecuteResultAsync(context);

        var csp = context.HttpContext.Response.Headers["Content-Security-Policy"].ToString();
        var html = GetResponseBody(context);

        var cspNonceMatch = Regex.Match(csp, @"'nonce-([A-Za-z0-9+/=]+)'");
        var htmlNonceMatch = Regex.Match(html, @"nonce=""([A-Za-z0-9+/=]+)""");

        Assert.True(cspNonceMatch.Success, "CSP should contain nonce");
        Assert.True(htmlNonceMatch.Success, "HTML should contain nonce");
        Assert.Equal(cspNonceMatch.Groups[1].Value, htmlNonceMatch.Groups[1].Value);
    }

    [Fact]
    public async Task FormatResponseAsync_GeneratesUniqueNoncePerExecution()
    {
        var formatter = new CheckSessionResponseFormatter();
        var response = CreateCheckSessionResponse();
        var actionResult = await formatter.FormatResponseAsync(response);
        var context1 = CreateActionContext();
        var context2 = CreateActionContext();

        await actionResult.ExecuteResultAsync(context1);
        await actionResult.ExecuteResultAsync(context2);

        var csp1 = context1.HttpContext.Response.Headers["Content-Security-Policy"].ToString();
        var csp2 = context2.HttpContext.Response.Headers["Content-Security-Policy"].ToString();

        var nonce1 = Regex.Match(csp1, @"'nonce-([A-Za-z0-9+/=]+)'").Groups[1].Value;
        var nonce2 = Regex.Match(csp2, @"'nonce-([A-Za-z0-9+/=]+)'").Groups[1].Value;

        Assert.NotEqual(nonce1, nonce2);
    }

    [Fact]
    public async Task FormatResponseAsync_ReplacesNoncePlaceholder()
    {
        var htmlTemplate = $"<script nonce=\"{NoncePlaceholder}\">test</script>";
        var formatter = new CheckSessionResponseFormatter();
        var response = new CheckSessionResponse(htmlTemplate, CookieName);
        var actionResult = await formatter.FormatResponseAsync(response);
        var context = CreateActionContext();

        await actionResult.ExecuteResultAsync(context);

        var html = GetResponseBody(context);
        Assert.DoesNotContain(NoncePlaceholder, html);
    }

    [Fact]
    public async Task FormatResponseAsync_NonceIsBase64Encoded()
    {
        var formatter = new CheckSessionResponseFormatter();
        var response = CreateCheckSessionResponse();
        var actionResult = await formatter.FormatResponseAsync(response);
        var context = CreateActionContext();

        await actionResult.ExecuteResultAsync(context);

        var csp = context.HttpContext.Response.Headers["Content-Security-Policy"].ToString();
        var nonceMatch = Regex.Match(csp, @"'nonce-([A-Za-z0-9+/=]+)'");
        Assert.True(nonceMatch.Success);

        var nonce = nonceMatch.Groups[1].Value;
        var bytes = Convert.FromBase64String(nonce);
        // 128 bits of randomness
        Assert.Equal(16, bytes.Length);
    }

    // The formatted result is cached, so it must execute more than once.
    [Fact]
    public async Task FormatResponseAsync_ActionResultIsReusable()
    {
        var formatter = new CheckSessionResponseFormatter();
        var response = CreateCheckSessionResponse();
        var actionResult = await formatter.FormatResponseAsync(response);

        var context1 = CreateActionContext();
        var context2 = CreateActionContext();
        var context3 = CreateActionContext();

        await actionResult.ExecuteResultAsync(context1);
        await actionResult.ExecuteResultAsync(context2);
        await actionResult.ExecuteResultAsync(context3);

        Assert.Equal(200, context1.HttpContext.Response.StatusCode);
        Assert.Equal(200, context2.HttpContext.Response.StatusCode);
        Assert.Equal(200, context3.HttpContext.Response.StatusCode);

        var nonce1 = ExtractNonceFromCsp(context1);
        var nonce2 = ExtractNonceFromCsp(context2);
        var nonce3 = ExtractNonceFromCsp(context3);

        Assert.NotEqual(nonce1, nonce2);
        Assert.NotEqual(nonce2, nonce3);
        Assert.NotEqual(nonce1, nonce3);
    }

    [Fact]
    public async Task FormatResponseAsync_SetsStatusCode200()
    {
        var formatter = new CheckSessionResponseFormatter();
        var response = CreateCheckSessionResponse();
        var actionResult = await formatter.FormatResponseAsync(response);
        var context = CreateActionContext();

        await actionResult.ExecuteResultAsync(context);

        Assert.Equal(200, context.HttpContext.Response.StatusCode);
    }

    [Fact]
    public async Task FormatResponseAsync_SetsContentTypeHtml()
    {
        var formatter = new CheckSessionResponseFormatter();
        var response = CreateCheckSessionResponse();
        var actionResult = await formatter.FormatResponseAsync(response);
        var context = CreateActionContext();

        await actionResult.ExecuteResultAsync(context);

        Assert.Equal("text/html", context.HttpContext.Response.ContentType);
    }

    [Fact]
    public async Task FormatResponseAsync_WritesHtmlToBody()
    {
        var htmlTemplate = "<!DOCTYPE html><html><body>Test</body></html>";
        var formatter = new CheckSessionResponseFormatter();
        var response = new CheckSessionResponse(htmlTemplate, CookieName);
        var actionResult = await formatter.FormatResponseAsync(response);
        var context = CreateActionContext();

        await actionResult.ExecuteResultAsync(context);

        var html = GetResponseBody(context);
        Assert.Contains("<!DOCTYPE html>", html);
        Assert.Contains("Test", html);
    }

    private static CheckSessionResponse CreateCheckSessionResponse()
    {
        var htmlTemplate = $@"<!DOCTYPE html>
<html>
<head>
    <script nonce=""{NoncePlaceholder}"">console.log('session check');</script>
</head>
<body></body>
</html>";
        return new CheckSessionResponse(htmlTemplate, CookieName);
    }

    private static ActionContext CreateActionContext()
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Response.Body = new MemoryStream();
        return new ActionContext(httpContext, new RouteData(), new ActionDescriptor());
    }

    private static string GetResponseBody(ActionContext context)
    {
        context.HttpContext.Response.Body.Position = 0;
        using var reader = new StreamReader(context.HttpContext.Response.Body, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static string ExtractNonceFromCsp(ActionContext context)
    {
        var csp = context.HttpContext.Response.Headers["Content-Security-Policy"].ToString();
        var match = Regex.Match(csp, @"'nonce-([A-Za-z0-9+/=]+)'");
        return match.Success ? match.Groups[1].Value : string.Empty;
    }

    [GeneratedRegex(@"script-src 'nonce-[A-Za-z0-9+/=]+'")]
    private static partial Regex ScriptSrcNoncePattern();
}
