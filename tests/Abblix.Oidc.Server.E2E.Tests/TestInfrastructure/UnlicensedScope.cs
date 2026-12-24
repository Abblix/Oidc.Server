// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections;
using System.Reflection;
using Abblix.Oidc.Server.Features.Licensing;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

/// <summary>
/// Leaves the process with no license and nothing counted, and puts back exactly what was there when disposed.
/// </summary>
internal sealed class UnlicensedScope : IDisposable
{
    private static readonly FieldInfo KnownIssuers = Field(typeof(LicenseChecker), "_knownIssuers");
    private static readonly FieldInfo KnownClientIds = Field(typeof(LicenseChecker), "_knownClientIds");
    private static readonly FieldInfo Licenses = Field(typeof(LicenseManager), "_licenses");
    private static readonly FieldInfo CurrentLicense = Field(typeof(LicenseManager), "_currentLicense");
    private static readonly object Manager = Field(typeof(LicenseChecker), "LicenseManager").GetValue(null)!;

    private readonly object? _knownIssuers = KnownIssuers.GetValue(null);
    private readonly object? _knownClientIds = KnownClientIds.GetValue(null);
    private readonly object? _currentLicense = CurrentLicense.GetValue(Manager);
    private readonly object[] _licenses = LoadedLicenses.Cast<object>().ToArray();

    public UnlicensedScope() => Set(knownIssuers: null, knownClientIds: null, currentLicense: null, licenses: []);

    /// <summary>
    /// Leaves <paramref name="license"/> as the only one, with nothing counted under it.
    /// </summary>
    public UnlicensedScope(License license) : this() => ((LicenseManager)Manager).AddLicense(license);

    public void Dispose() => Set(_knownIssuers, _knownClientIds, _currentLicense, _licenses);

    private static IList LoadedLicenses => (IList)Licenses.GetValue(Manager)!;

    private static void Set(object? knownIssuers, object? knownClientIds, object? currentLicense, object[] licenses)
    {
        KnownIssuers.SetValue(null, knownIssuers);
        KnownClientIds.SetValue(null, knownClientIds);
        LoadedLicenses.Clear();
        foreach (var license in licenses)
            LoadedLicenses.Add(license);
        CurrentLicense.SetValue(Manager, currentLicense);
    }

    private static FieldInfo Field(Type type, string name)
        => type.GetField(name, BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance)
           ?? throw new InvalidOperationException($"{type.Name} has no field {name}");
}
