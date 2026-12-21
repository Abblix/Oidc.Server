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
using System.Runtime.Loader;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// Read off disk: a test assembly this one does not reference is never loaded and would read as declaring nothing
// Loaded once per run, because each load hooks the resolver of the default context
internal static class BuiltAssemblies
{
    private static readonly Lazy<(IReadOnlyList<Assembly> All, IReadOnlySet<string> SourceNames)> Loaded = new(Load);

    public static IReadOnlyList<Assembly> All => Loaded.Value.All;

    // Told apart by the file names under src, not by load path: a package this assembly references is loaded beside it
    public static IEnumerable<Assembly> Library
        => Loaded.Value.All.Where(assembly => Loaded.Value.SourceNames.Contains(assembly.GetName().Name!));

    private static (IReadOnlyList<Assembly> All, IReadOnlySet<string> SourceNames) Load()
    {
        var root = RepositoryRoot();
        var sourceNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var byName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var neighbours = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // Only outputs of this run's framework: older copies hold older type shapes and fail to load with a
        // misleading type mismatch. Taken from where this assembly runs, so it cannot drift
        var built = Path.Combine(
            Path.GetFileName(Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar))!),
            Path.GetFileName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar)));

        foreach (var area in new[] { "src", "tests" })
        {
            foreach (var path in Directory.EnumerateFiles(
                         Path.Combine(root, area), "*.dll", SearchOption.AllDirectories))
            {
                if (!path.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}{built}{Path.DirectorySeparatorChar}"))
                    continue;

                var file = Path.GetFileName(path);

                // Everything found is offered to the loader: reading a type resolves the types it mentions, and a
                // package assembly may sit beside only its own consumer
                neighbours.TryAdd(file, path);

                if (!file.StartsWith("Abblix.", StringComparison.Ordinal))
                    continue;

                // The first copy wins, and every copy is built from this same tree in the same run.
                byName.TryAdd(file, path);
                if (area == "src")
                    sourceNames.Add(Path.GetFileNameWithoutExtension(file));
            }
        }

        AssemblyLoadContext.Default.Resolving += (context, name) =>
            name.Name is { } simple && neighbours.TryGetValue(simple + ".dll", out var found)
                ? context.LoadFromAssemblyPath(found)
                : null;

        var loaded = new List<Assembly>();
        foreach (var path in byName.Values)
        {
            try
            {
                // Loaded by path rather than by name: an assembly that is nobody's dependency is not
                // findable by name, and those are exactly the ones this walk exists to reach.
                loaded.Add(AssemblyLoadContext.Default.LoadFromAssemblyPath(path));
            }
            catch (Exception)
            {
                // A file that cannot be loaded is skipped, and every walk over this list is then blind
                // to it; only an assembly a caller names in its own floor is missed loudly.
            }
        }

        return (loaded, sourceNames);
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
