// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Reflection;
using System.Runtime.CompilerServices;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Oidc.Server.Mvc.Filters;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.AspNetCore.Routing;
using Xunit.Sdk;

namespace Abblix.Oidc.Server.Mvc.UnitTests.ActionResults;

// The controllers are marked as APIs, so the framework replaces a client error result it recognizes with a
// problem document: no refusal may be a result it can attach a body to.
public class RefusalsCarryNoSynthesizedBodyTests
{
    private const string Realm = "test-realm";

    private static readonly string[] DPoPAlgs = [SigningAlgorithms.RS256];

    // The arm taken depends on the error, the way it is formatted and the fallback status together.
    [Fact]
    public void NoFormattedError_IsAResultTheFrameworkWouldGiveABody()
    {
        var codes = typeof(ErrorCodes)
            .GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field is { IsLiteral: true, IsInitOnly: false })
            .Select(field => (string)field.GetRawConstantValue()!)
            .ToArray();

        Assert.NotEmpty(codes);

        foreach (var code in codes)
        {
            AssertNoSynthesizedBody(new OidcError(code, "description"), code);
        }
    }

    // The formatter tells some error shapes apart by type rather than by code.
    [Fact]
    public void NoErrorShape_IsAResultTheFrameworkWouldGiveABody()
    {
        var shapes = typeof(OidcError).Assembly
            .GetTypes()
            .Where(type => typeof(OidcError).IsAssignableFrom(type) && type is { IsAbstract: false })
            .ToArray();

        Assert.NotEmpty(shapes);

        foreach (var shape in shapes)
        {
            // Built without a constructor on purpose: what decides the arm is the type, and a shape whose
            // constructor this test could not satisfy would otherwise leave the population quietly smaller.
            var error = (OidcError)RuntimeHelpers.GetUninitializedObject(shape);
            AssertNoSynthesizedBody(error, shape.Name);
        }

        // The one shape whose arm depends on a value it carries rather than on its type.
        AssertNoSynthesizedBody(new TooManyRequestsError("too many", TimeSpan.FromSeconds(1), CallerRateLimiters.Introspection), "with an interval");
        AssertNoSynthesizedBody(new TooManyRequestsError("too many", RetryAfter: null, CallerRateLimiters.Introspection), "naming no interval");
    }

    [Fact]
    public void NoRefusalTheFilterAnswers_IsAResultTheFrameworkWouldGiveABody()
    {
        var exceptions = new[] { typeof(OidcError).Assembly, typeof(JsonWebToken).Assembly }
            .SelectMany(assembly => assembly.GetTypes())
            .Where(type => typeof(Exception).IsAssignableFrom(type) && type is { IsAbstract: false })
            .ToArray();

        Assert.NotEmpty(exceptions);

        var answered = 0;
        foreach (var type in exceptions)
        {
            var context = ExceptionContextFor((Exception)RuntimeHelpers.GetUninitializedObject(type));

            new ReturnsLibraryRefusalStatusAttribute().OnException(context);
            if (context.Result is not { } result)
                continue;

            answered++;
            AssertNoBodyWouldBeAttached(
                result, $"the refusal for {type.Name} would come back with a body the library never wrote");
        }

        // The filter answers something, so a run that found nothing to check fails rather than passing.
        Assert.NotEqual(0, answered);
    }

    private static void AssertNoSynthesizedBody(OidcError error, string what)
    {
        // What an endpoint of this adapter passes: a request refused, a caller unauthenticated, and a
        // client that was not found, which is the one that reaches the arm the other two step over.
        var fallbacks = new[]
        {
            StatusCodes.Status400BadRequest,
            StatusCodes.Status401Unauthorized,
            StatusCodes.Status404NotFound,
        };

        foreach (var fallback in fallbacks)
        {
            AssertNoBodyWouldBeAttached(
                error.Format(fallback, Realm),
                $"{what} would come back with a body the library never wrote");

            AssertNoBodyWouldBeAttached(
                error.Format(fallback, Realm, DPoPAlgs, advertiseBearer: true),
                $"{what} would come back with a body the library never wrote, under the DPoP overload");
        }
    }

    private static void AssertNoBodyWouldBeAttached(IActionResult result, string whatWouldBeWrong)
        => Assert.False(result is IClientErrorActionResult, whatWouldBeWrong);

    // A check that stopped refusing anything would read as a file of passing rows.
    [Fact]
    public void TheCheckTheseRowsRun_RefusesAResultTheFrameworkWouldGiveABody()
    {
        Assert.ThrowsAny<XunitException>(
            () => AssertNoBodyWouldBeAttached(
                new StatusCodeResult(StatusCodes.Status400BadRequest), "a refusal built the ordinary way"));

        AssertNoBodyWouldBeAttached(
            new StatusOnlyResult(StatusCodes.Status400BadRequest), "the result this adapter returns instead");
    }

    private static ExceptionContext ExceptionContextFor(Exception exception)
        => new(
            new ActionContext(new DefaultHttpContext(), new RouteData(), new ActionDescriptor()),
            [])
        {
            Exception = exception,
        };
}
