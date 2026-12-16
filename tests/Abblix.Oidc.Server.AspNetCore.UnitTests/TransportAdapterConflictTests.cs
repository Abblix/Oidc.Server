// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Reflection;
using System.Reflection.Emit;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.AspNetCore.UnitTests;

// The adapter list is supplied rather than read from the AppDomain: loading the other adapter here is
// irreversible and would trip every test that maps endpoints.
public class TransportAdapterConflictTests
{
    private const string Message = "remove one of the two packages";

    private static Assembly Named(string name)
        => AssemblyBuilder.DefineDynamicAssembly(new AssemblyName(name), AssemblyBuilderAccess.Run);

    [Fact]
    public void An_application_that_loaded_the_other_adapter_is_refused()
    {
        var exception = Assert.Throws<InvalidOperationException>(
            () => TransportAdapterConflict.ThrowIfLoaded(
                TransportAdapterConflict.MvcAdapterAssemblyName,
                Message,
                [Named("SomeHost"), Named(TransportAdapterConflict.MvcAdapterAssemblyName)]));

        Assert.Equal(Message, exception.Message);
    }

    // A name merely starting or ending the same way is another assembly: refusing over it would fail a host that
    // has done nothing wrong.
    [Theory]
    [InlineData("Abblix.Oidc.Server")]
    [InlineData("Abblix.Oidc.Server.MinimalApi")]
    [InlineData("Abblix.Oidc.Server.MvcSomethingElse")]
    [InlineData("Contoso.Abblix.Oidc.Server.Mvc")]
    public void An_application_without_the_other_adapter_starts(string assemblyName)
    {
        var exception = Record.Exception(
            () => TransportAdapterConflict.ThrowIfLoaded(
                TransportAdapterConflict.MvcAdapterAssemblyName,
                Message,
                [Named("SomeHost"), Named(assemblyName)]));

        Assert.Null(exception);
    }

    // The contract declared here stands in for one an adapter registers, with the guard pointed at this assembly.
    [Fact]
    public void An_application_that_registered_the_other_adapter_is_refused()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IAdapterContract, AdapterContract>();

        var exception = Assert.Throws<InvalidOperationException>(
            () => TransportAdapterConflict.ThrowIfRegistered(services, ThisAssemblyName, Message));

        Assert.Equal(Message, exception.Message);
    }

    [Fact]
    public void An_application_without_the_other_adapter_registered_starts()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IAdapterContract, AdapterContract>();

        var exception = Record.Exception(
            () => TransportAdapterConflict.ThrowIfRegistered(services, "Some.Other.Adapter", Message));

        Assert.Null(exception);
    }

    private static string ThisAssemblyName => typeof(IAdapterContract).Assembly.GetName().Name!;

    private interface IAdapterContract;

    private sealed class AdapterContract : IAdapterContract;
}
