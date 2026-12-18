// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.DependencyInjection.UnitTests;

// The composite reads its members at resolve time, so a member added after composing is picked up with no
// recompose.
public class LiveCompositionTests
{
    [Fact]
    public void MemberAddedAfterCompose_IsVisibleToCompositeAtResolve()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPipelineStep, StepA>();
        services.AddSingleton<IPipelineStep, StepB>();
        services.Compose<IPipelineStep, PipelineComposite>();

        services.Decompose<IPipelineStep>()
            .AddLast(ServiceDescriptor.Singleton<IPipelineStep, StepC>());

        using var provider = services.BuildServiceProvider();

        Assert.Equal("A,B,C", provider.GetRequiredService<IPipelineStep>().Name);
    }

    [Fact]
    public void AKeyedRegistrationCannotPassItselfOffAsAMember()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPipelineStep, StepA>();
        services.AddSingleton<IPipelineStep, StepB>();
        services.Compose<IPipelineStep, PipelineComposite>();

        // A member's key is one only the composition machinery can build, so a host's own keyed registration,
        // by name or by type, stays outside the family.
        services.AddKeyedSingleton<IPipelineStep, StepC>(typeof(PipelineComposite));

        using var provider = services.BuildServiceProvider();

        Assert.Equal("A,B", provider.GetRequiredService<IPipelineStep>().Name);
        Assert.IsType<StepC>(provider.GetRequiredKeyedService<IPipelineStep>(typeof(PipelineComposite)));
    }
}
