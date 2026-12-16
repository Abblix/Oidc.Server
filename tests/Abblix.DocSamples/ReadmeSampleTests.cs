// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Xunit;

namespace Abblix.DocSamples;

// The build is the compile assertion; these rows check what the compiler cannot see.
public class ReadmeSampleTests
{
    [Fact]
    public void EveryEnrolledSampleMatchesTheCopyTheCompilerChecked()
    {
        var root = RepositoryRoot();
        var drifted = new List<string>();

        foreach (var sample in Enrolment.ReadmeCompiled)
        {
            var (_, documented) = ReadmeSampleReader.Read(root, sample);
            var compiled = Meaningful(Region(CopyOf(root, sample), "sample"));

            if (!Meaningful(documented).SequenceEqual(compiled))
            {
                drifted.Add(
                    $"{sample}: the README block and the copy's marked sample are not the same lines "
                    + "in the same order");
            }
        }

        Assert.Empty(drifted);
    }

    // An import only the copy has is one the reader lacks: the copy would build while their paste would not.
    [Fact]
    public void ACopyImportsWhatTheReadmeShowsAndOnlyAmbientNamesBesides()
    {
        var root = RepositoryRoot();
        var wrong = new List<string>();

        foreach (var sample in Enrolment.ReadmeCompiled)
        {
            var (documented, _) = ReadmeSampleReader.Read(root, sample);
            var copy = CopyOf(root, sample);

            var ambient = ReadmeSampleReader.NamespacesIn(string.Join('\n', Region(copy, "ambient")));
            var declared = ReadmeSampleReader.NamespacesIn(File.ReadAllText(copy))
                .Except(ambient, StringComparer.Ordinal);

            if (!documented.OrderBy(name => name, StringComparer.Ordinal)
                    .SequenceEqual(declared.OrderBy(name => name, StringComparer.Ordinal)))
            {
                wrong.Add(
                    $"{sample}: the README shows [{string.Join(", ", documented)}] and the copy declares "
                    + $"[{string.Join(", ", declared)}] outside its ambient region");
            }

            var invented = ambient
                .Where(name => !ReadmeSampleReader.TemplateImplicitUsings.Contains(name))
                .ToArray();

            if (invented.Length > 0)
            {
                wrong.Add(
                    $"{sample}: the copy calls [{string.Join(", ", invented)}] ambient, and the web "
                    + "template imports no such namespace, so the reader would have to write it");
            }
        }

        Assert.Empty(wrong);
    }

    [Fact]
    public void TheUncompiledRemainderIsWhatTheEnrolmentSays()
    {
        var root = RepositoryRoot();
        var files = ReadmeSampleReader.Files(root);

        // Two controls: a wrong root or an unread src/ would otherwise pass as READMEs with no code.
        Assert.Contains("README.md", files);
        Assert.True(files.Count > 1, "only the repository's own README was found, so src/ went unread");

        var total = ReadmeSampleReader.BlockCount(root);
        Assert.True(total > Enrolment.ReadmeCompiled.Count, $"the READMEs carry {total} C# block(s)");

        Assert.Equal(Enrolment.ReadmeUnenrolled, total - Enrolment.ReadmeCompiled.Count);
    }

    // Missing markers throw: an empty region would compare equal to nothing and pass.
    private static IReadOnlyList<string> Region(string copyPath, string marker)
    {
        var lines = File.ReadAllLines(copyPath);
        var begin = Array.FindIndex(lines, line => line.Trim() == $"// <{marker}>");
        var end = Array.FindIndex(lines, line => line.Trim() == $"// </{marker}>");

        if (begin < 0 || end < begin)
            throw new InvalidOperationException($"{copyPath} carries no // <{marker}> region.");

        return lines[(begin + 1)..end];
    }

    private static IReadOnlyList<string> Meaningful(IEnumerable<string> lines)
        => lines.Select(line => line.Trim()).Where(line => line.Length > 0).ToArray();

    [Theory]
    [InlineData("using A;\nusing B;\nCall();", "A,B", "Call();")]
    [InlineData("using A; // why\nusing B;\nCall();", "", "using A; // why|using B;|Call();")]
    [InlineData("using A; /* why */\nusing B;\nCall();", "", "using A; /* why */|using B;|Call();")]
    [InlineData("using A;\n#pragma warning disable CS0618\nusing B;\nCall();", "A", "#pragma warning disable CS0618|using B;|Call();")]
    [InlineData("using A;\n// why\nusing B;\nCall();", "A", "// why|using B;|Call();")]
    [InlineData("using A;\nusing B; // why\nCall();", "A", "using B; // why|Call();")]
    [InlineData("using A;\nusing B; Call();", "A,B", "Call();")]
    [InlineData("using A;\nusing var scope = Create();", "A", "using var scope = Create();")]
    public void OnlyImportsWithNothingAroundThemAreImports(string block, string imports, string body)
    {
        var (usings, rest) = ReadmeSampleReader.Split(block.Split('\n'));

        Assert.Equal(imports.Split(',', StringSplitOptions.RemoveEmptyEntries), usings);
        Assert.Equal(body.Split('|'), Meaningful(rest));
    }

    private static string CopyOf(string repositoryRoot, ReadmeSample sample) => Path.Combine(
        repositoryRoot, "tests", "Abblix.DocSamples", "Samples", sample.Copy);

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(
            Path.GetDirectoryName(typeof(ReadmeSampleTests).Assembly.Location)!);

        while (directory is not null && !Directory.Exists(Path.Combine(directory.FullName, "src")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException(
            "No directory above the test assembly contains src/, so the READMEs cannot be read at all.");
    }
}
