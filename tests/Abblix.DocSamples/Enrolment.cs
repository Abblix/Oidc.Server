// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.DocSamples;

// Unenrolled blocks are counted and asserted, so adding a sample to a library forces a decision.
public static class Enrolment
{
    public static IReadOnlyList<DocSample> Compiled { get; } =
    [
        new("M:Abblix.Jwt.Vault.ServiceCollectionExtensions.AddVaultCustodian("
            + "Microsoft.Extensions.DependencyInjection.IServiceCollection,"
            + "System.Action{Abblix.Jwt.Vault.VaultTransitOptions})", 0, "VaultCustodian.cs"),

        new("M:Abblix.Jwt.Azure.ServiceCollectionExtensions.AddAzureCustodian("
            + "Microsoft.Extensions.DependencyInjection.IServiceCollection,"
            + "System.Action{Abblix.Jwt.Azure.AzureKeyVaultOptions})", 0, "AzureCustodian.cs"),

        new("P:Abblix.Oidc.Server.Features.UserAuthentication.AuthSession.AdditionalClaims", 0,
            "AdditionalClaims.cs"),

        new("M:Abblix.Oidc.Server.Features.BackChannelAuthentication.UserDeviceAuthenticationHandlerStub"
            + ".InitiateAuthenticationAsync("
            + "Abblix.Oidc.Server.Features.MultiTenancy.TenantDefinition,"
            + "Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces"
            + ".ValidBackChannelAuthenticationRequest)", 0, "BackChannelHandler.cs"),

        new("T:Abblix.Oidc.Server.Features.MultiTenancy.TenantScope", 0, "TenantScope.cs"),
        new("T:Abblix.Oidc.Server.Features.Telemetry.OidcTelemetry", 0, "OpenTelemetrySetup.cs"),
        new("T:Abblix.Oidc.Server.Features.Telemetry.IEndpointSpanEnricher", 0, "SpanEnricher.cs"),
        new("T:Abblix.SharedSignals.Telemetry.SharedSignalsTelemetry", 0, "SharedSignalsTelemetrySetup.cs"),
    ];

    // Asserted by equality, so a documentation file that stops reaching the output fails. The two source
    // generators are not referenced: their assemblies cannot load here, so their samples are not checked.
    public const int Libraries = 21;

    // Asserted because the MSBuild-written list can arrive empty without anything else failing.
    public const int References = 21;

    // Meant to fall: enrolling a sample takes one off, and a new library sample adds one.
    public const int Unenrolled = 9;

    // A README ships inside its package, so its snippets reach consumers while no compiler reads them.
    public static IReadOnlyList<ReadmeSample> ReadmeCompiled { get; } =
    [
        new("README.md", 0, "ReadmeQuickstart.cs"),
        new("src/Abblix.Oidc.Server.SharedSignals/README.md", 0, "SharedSignalsMultiTenancy.cs"),
        new("src/Abblix.Oidc.Server.SharedSignals/README.md", 1, "SharedSignalsConfiguredStreams.cs"),
        new("src/Abblix.SharedSignals/README.md", 1, "SharedSignalsSubjectFormat.cs"),
        new("src/Abblix.Oidc.Server.Mvc/README.md", 0, "MvcQuickstart.cs"),
        new("src/Abblix.Oidc.Server.MinimalApi/README.md", 0, "ReadmeQuickstart.cs"),
        new("src/Abblix.Oidc.Server.Mvc/README.md", 1, "MvcRoutes.cs"),
        new("src/Abblix.Oidc.Server/README.md", 0, "ClientIdMetadataDocuments.cs"),
        new("src/Abblix.AuthZen.Server/README.md", 0, "AuthZenServerWiring.cs"),
        new("src/Abblix.AuthZen.Server/README.md", 1, "AuthZenPolicy.cs"),
        new("src/Abblix.AuthZen.Client/README.md", 0, "AuthZenClientCall.cs"),
        new("src/Abblix.AuthZen.Client/README.md", 1, "AuthZenCallCredential.cs"),
        new("src/Abblix.AuthZen.Client/README.md", 2, "AuthZenSeveralDecisionPoints.cs"),
    ];

    // Most of these are fragments, which need a wrapper supplying their ambient names to compile.
    public const int ReadmeUnenrolled = 55;
}
