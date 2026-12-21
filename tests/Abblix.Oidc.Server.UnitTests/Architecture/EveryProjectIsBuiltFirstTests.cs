// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Xml.Linq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Architecture;

// CI builds each test project alone, so a walk reads only the projects this one references.
// The references are those the build resolved, conditions applied, not a reading of project files.
public class EveryProjectIsBuiltFirstTests
{
    [Fact]
    public void EveryProjectOfTheSolutionIsBuiltBeforeThisOne()
    {
        var root = RepositoryRoot();
        var self = Path.Combine(root, "tests", "Abblix.Oidc.Server.UnitTests", "Abblix.Oidc.Server.UnitTests.csproj");

        var solution = XDocument.Load(Path.Combine(root, "Abblix.Oidc.slnx"))
            .Descendants("Project")
            .Select(project => Path.GetFullPath(Path.Combine(root, (string)project.Attribute("Path")!)))
            .ToHashSet(StringComparer.Ordinal);

        var directory = Path.GetDirectoryName(self)!;
        var direct = Written("ProjectReferences")
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(reference => Path.GetFullPath(Path.Combine(directory, reference)))
            .ToArray();

        // The control, on the LAST reference this project declares: an attribute written from an item group
        // placed above the references sees none, so every project would read as unreached.
        var last = Path.Combine(root, "src", "Abblix.Oidc.Server.SourceGenerators.Telemetry", "Abblix.Oidc.Server.SourceGenerators.Telemetry.csproj");
        Assert.True(direct.Contains(last, StringComparer.Ordinal),
            $"the references written into this assembly do not include {Path.GetRelativePath(root, last)}");

        var reached = direct
            .Concat(RestoredReferences(Path.GetFullPath(Path.Combine(directory, Written("ProjectAssetsFile"))), directory))
            .ToHashSet(StringComparer.Ordinal);

        var unreached = solution
            .Where(project => !string.Equals(project, self, StringComparison.Ordinal) && !reached.Contains(project))
            .Select(project => Path.GetRelativePath(root, project))
            .Order(StringComparer.Ordinal)
            .ToArray();

        Assert.True(unreached.Length == 0,
            $"in Abblix.Oidc.slnx but not reached through this project's references: {string.Join(", ", unreached)}");
    }

    private static string Written(string key)
        => typeof(EveryProjectIsBuiltFirstTests).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(attribute => attribute.Key == key)
            .Value!;

    // The restore file records each project relative to the project file's folder, not its own.
    private static IEnumerable<string> RestoredReferences(string assetsFile, string projectDirectory)
    {
        using var assets = JsonDocument.Parse(File.ReadAllText(assetsFile));

        return assets.RootElement.GetProperty("libraries").EnumerateObject()
            .Where(library => library.Value.GetProperty("type").GetString() == "project")
            .Select(library => Path.GetFullPath(Path.Combine(projectDirectory, library.Value.GetProperty("path").GetString()!)))
            .ToArray();
    }

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Abblix.Oidc.slnx")))
            directory = directory.Parent;

        Assert.NotNull(directory);
        return directory.FullName;
    }
}
