// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Reflection;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Xunit;

namespace Abblix.DocSamples;

// The build is the compile assertion; these rows check what the compiler cannot see.
public class DocSampleTests
{
    // Each copy marks its sample, so the two line lists can be compared for equality: order and omissions
    // count. Indentation and blank lines do not, since the wrapper indents what it encloses.
    [Fact]
    public void EveryEnrolledSampleMatchesTheCopyTheCompilerChecked()
    {
        var root = RepositoryRoot();
        var drifted = new List<string>();

        foreach (var sample in Enrolment.Compiled)
        {
            var documented = Meaningful(DocSampleReader.Read(sample));
            var compiled = Meaningful(MarkedRegion(CopyOf(root, sample)));

            if (!documented.SequenceEqual(compiled))
            {
                drifted.Add(
                    $"{sample}: the doc comment has {documented.Count} line(s), the copy's marked sample "
                    + $"has {compiled.Count}, and they are not the same lines in the same order");
            }
        }

        Assert.Empty(drifted);
    }

    // Missing markers throw: an empty region would compare equal to nothing and pass.
    private static IReadOnlyList<string> MarkedRegion(string copyPath)
    {
        var lines = File.ReadAllLines(copyPath);
        var begin = Array.FindIndex(lines, line => line.Trim() == "// <sample>");
        var end = Array.FindIndex(lines, line => line.Trim() == "// </sample>");

        if (begin < 0 || end < begin)
            throw new InvalidOperationException($"{copyPath} carries no // <sample> region.");

        return lines[(begin + 1)..end];
    }

    private static IReadOnlyList<string> Meaningful(IEnumerable<string> lines)
        => lines.Select(line => line.Trim()).Where(line => line.Length > 0).ToArray();

    // A copy nobody enrolled still compiles and looks like coverage, while nothing compares it to any text.
    [Fact]
    public void EveryCopyIsNamedByAnEnrolment()
    {
        var directory = Path.Combine(
            RepositoryRoot(), "tests", "Abblix.DocSamples", "Samples");

        var files = Directory.EnumerateFiles(directory, "*.cs").Select(Path.GetFileName).ToArray();

        // Control: an unread directory must not pass as "no orphans".
        Assert.NotEmpty(files);

        // Both enrolments, because README copies and doc-comment copies share the directory.
        var enrolled = Enrolment.Compiled.Select(sample => sample.Copy)
            .Concat(Enrolment.ReadmeCompiled.Select(sample => sample.Copy))
            .ToHashSet(StringComparer.Ordinal);

        var orphans = files.Where(file => !enrolled.Contains(file!)).ToArray();

        Assert.True(orphans.Length == 0, $"under Samples/ but enrolled by nothing: {string.Join(", ", orphans)}");
    }

    [Fact]
    public void TheUncompiledRemainderIsWhatTheEnrolmentSays()
    {
        // Every referenced project must have put its documentation here, or the gate silently reads less.
        // A dropped reference that still arrives transitively is caught by the reference count.
        var documented = DocSampleReader.Documents()
            .Select(document => (string?)document.Root!.Element("assembly")!.Element("name")!)
            .ToHashSet(StringComparer.Ordinal);

        var referenced = DocSampleReader.ReferencedProjects();

        // Control: a renamed key or a misplaced item group yields an empty list that Assert.All passes over.
        Assert.Equal(Enrolment.References, referenced.Count);

        // Bare names: a path written with backslashes would not split into a file name on Linux.
        Assert.All(referenced, project => Assert.DoesNotContain('/', project));
        Assert.All(referenced, project => Assert.DoesNotContain('\\', project));

        Assert.All(referenced, project => Assert.Contains(project, documented));

        // The number of documentation files, so a library no longer built into this output fails.
        Assert.Equal(Enrolment.Libraries, documented.Count);

        var total = DocSampleReader.BlockCount();
        Assert.True(total > Enrolment.Compiled.Count, $"the documents carry {total} code block(s)");

        Assert.Equal(Enrolment.Unenrolled, total - Enrolment.Compiled.Count);
    }

    // A stub named like a shipped type would satisfy the compiler and hide a rename. Read the assemblies
    // beside this one, all types: GetReferencedAssemblies lists only what the code touches.
    [Fact]
    public void NoStubShadowsATypeTheLibraryShips()
    {
        var beside = Path.GetDirectoryName(typeof(DocSampleTests).Assembly.Location)!;
        // Neither test assembly ships, so neither can shadow a name a consumer sees.
        string[] notLibraries = ["Abblix.DocSamples", "Abblix.DocSamples.WebTemplate"];

        var libraries = Directory
            .EnumerateFiles(beside, "Abblix.*.dll")
            .Where(path => !notLibraries.Contains(Path.GetFileNameWithoutExtension(path)))
            .Select(Assembly.LoadFrom)
            .ToArray();

        var shipped = libraries
            .SelectMany(assembly => assembly.GetTypes())
            .Select(type => type.Name)
            .ToHashSet(StringComparer.Ordinal);

        var stubs = typeof(DocSampleTests).Assembly
            .GetTypes()
            .Where(type => type.Namespace == "Abblix.DocSamples.Stubs")
            .Select(type => type.Name)
            .ToArray();

        // Controls: an empty stub set, or a shipped set that lost a library, would pass unnoticed.
        Assert.NotEmpty(stubs);
        Assert.Equal(Enrolment.Libraries, libraries.Length);
        Assert.Contains(nameof(CustodianHeldKeys), shipped);
        Assert.Contains(nameof(AuthSession), shipped);

        Assert.DoesNotContain(stubs, shipped.Contains);
    }

    private static string CopyOf(string repositoryRoot, DocSample sample) => Path.Combine(
        repositoryRoot,
        "tests",
        "Abblix.DocSamples",
        "Samples",
        sample.Copy);

    // By a landmark rather than a parent count, which changes with the target framework and configuration.
    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(
            Path.GetDirectoryName(typeof(DocSampleTests).Assembly.Location)!);

        while (directory is not null && !Directory.Exists(Path.Combine(directory.FullName, "src")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException(
            "No directory above the test assembly contains src/, so the samples cannot be read at all.");
    }
}
