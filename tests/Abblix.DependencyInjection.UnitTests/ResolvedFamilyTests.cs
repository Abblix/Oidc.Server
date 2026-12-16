// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System;
using System.Linq;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.DependencyInjection.UnitTests;

public class ResolvedFamilyTests
{
    private const string EmailKey = "email";

    [Fact]
    public void Decompose_ReturnsTheMembersOfAComposedFamily()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPipelineStep, StepA>();
        services.AddSingleton<IPipelineStep, StepB>();
        services.Compose<IPipelineStep, PipelineComposite>();

        using var provider = services.BuildServiceProvider();

        // The composite hides its members from plain resolution, so this is the only way to see them.
        Assert.Equal(["A", "B"], provider.Decompose<IPipelineStep>().Select(step => step.Name));
        Assert.IsType<PipelineComposite>(provider.GetRequiredService<IPipelineStep>());
    }

    [Fact]
    public void Decompose_ReturnsTheMembersOfAFamilyThatWasNeverComposed()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPipelineStep, StepA>();
        services.AddSingleton<IPipelineStep, StepB>();

        using var provider = services.BuildServiceProvider();

        Assert.Equal(["A", "B"], provider.Decompose<IPipelineStep>().Select(step => step.Name));
    }

    [Fact]
    public void Decompose_ReturnsTheMembersOfAKeyedFamily()
    {
        var services = new ServiceCollection();
        services.AddKeyedSingleton<IPipelineStep, StepA>(EmailKey);
        services.AddKeyedSingleton<IPipelineStep, StepB>(EmailKey);
        services.ComposeKeyed<IPipelineStep, PipelineComposite>(EmailKey);

        using var provider = services.BuildServiceProvider();

        Assert.Equal(["A", "B"], provider.Decompose<IPipelineStep>(EmailKey).Select(step => step.Name));
    }

    [Fact]
    public void Decompose_RefusesAFamilyWithNoMembers()
    {
        var services = new ServiceCollection();

        using var provider = services.BuildServiceProvider();

        // An empty answer is also what an out-of-date key gets, and a consumer judging a pipeline would read
        // it as every step being absent.
        var exception = Assert.Throws<InvalidOperationException>(() => provider.Decompose<IPipelineStep>());
        Assert.Contains(nameof(IPipelineStep), exception.Message);
    }

    [Fact]
    public void Decompose_RefusesAKeyedFamilyWithNoMembers_NamingTheKey()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPipelineStep, StepA>();

        using var provider = services.BuildServiceProvider();

        var exception = Assert.Throws<InvalidOperationException>(
            () => provider.Decompose<IPipelineStep>(EmailKey));

        Assert.Contains(EmailKey, exception.Message);
    }

    [Fact]
    public void Decompose_SeesAMemberTheCursorAddedAfterComposition()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPipelineStep, StepA>();
        services.AddSingleton<IPipelineStep, StepB>();
        services.Compose<IPipelineStep, PipelineComposite>();
        services.Decompose<IPipelineStep>().AddLast(ServiceDescriptor.Singleton<IPipelineStep, StepC>());

        using var provider = services.BuildServiceProvider();

        Assert.Equal(["A", "B", "C"], provider.Decompose<IPipelineStep>().Select(step => step.Name));
    }
}
