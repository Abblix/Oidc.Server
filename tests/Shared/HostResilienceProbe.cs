// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

// Spelled out rather than left to ImplicitUsings, because this file is compiled into suites that do not enable it.
using System;
using Microsoft.Extensions.DependencyInjection;
using Polly;

// Linked into the test project of every package with an outbound client, so it has a namespace of its own.
namespace Abblix.Tests.Shared;

public static class HostResilienceProbe
{
    // The retry delay is removed so a test does not pay the production backoff.
    public static IHttpClientBuilder AddResilienceOfATypicalHost(this IHttpClientBuilder builder)
    {
        builder.AddStandardResilienceHandler(options =>
        {
            options.Retry.MaxRetryAttempts = 2;
            options.Retry.Delay = TimeSpan.Zero;
            options.Retry.BackoffType = DelayBackoffType.Constant;
            options.Retry.UseJitter = false;
        });

        return builder;
    }
}
