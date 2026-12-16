// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Linq;
using Abblix.DependencyInjection.UnitTests.Model;

namespace Abblix.DependencyInjection.UnitTests;

// Compose finds by reflection the public constructor that takes the members as an array.
internal sealed class PrimaryServiceComposite : IPrimaryService
{
    private readonly IPrimaryService[] _inner;
    public PrimaryServiceComposite(IPrimaryService[] inner) => _inner = inner;
    public string GetValue() => string.Join(",", _inner.Select(x => x.GetValue()));
}