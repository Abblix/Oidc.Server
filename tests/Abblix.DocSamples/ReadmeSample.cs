// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Reflection;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Abblix.DocSamples;

// Keyed by position, since a README block has no other name: a block inserted above re-points the
// enrolment, and only the text comparison catches it.
public sealed record ReadmeSample(string Readme, int Index, string Copy)
{
    public override string ToString() => $"{Readme}#{Index}";
}

// A snippet must compile in the reader's web project: the packages plus the template's implicit usings,
// which this test project lacks, so a copy declares those in its ambient region.
public static class ReadmeSampleReader
{
    // Computed by the SDK through the WebTemplate project: a frozen list would stay green after the
    // template dropped an import a sample leans on.
    public static IReadOnlySet<string> TemplateImplicitUsings { get; } = ReadTemplateUsings();

    private static IReadOnlySet<string> ReadTemplateUsings()
    {
        const string Companion = "Abblix.DocSamples.WebTemplate";

        Assembly companion;
        try
        {
            companion = Assembly.Load(Companion);
        }
        catch (FileNotFoundException notFound)
        {
            // Loaded by name, so the runtime resolves it like any other reference.
            throw new InvalidOperationException(
                $"{Companion} is not beside the tests, so the web template's imports cannot be read.",
                notFound);
        }

        var names = companion
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .Where(metadata => metadata.Key == "WebTemplateImplicitUsings")
            .SelectMany(metadata => (metadata.Value ?? string.Empty).Split(
                ';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToHashSet(StringComparer.Ordinal);

        if (names.Count == 0)
        {
            throw new InvalidOperationException(
                "The companion project carries no implicit usings, which no web-SDK project does: its "
                + "attribute was renamed, or its item group moved above the SDK props it reads.");
        }

        return names;
    }

    // Discovered rather than listed, so a new library's README is counted from the start.
    public static IReadOnlyList<string> Files(string repositoryRoot)
    {
        // The root README passes the existence check too, or a row asserting it is listed measures nothing.
        var candidates = Directory
            .EnumerateDirectories(Path.Combine(repositoryRoot, "src"))
            .Select(directory => Path.Combine(directory, "README.md"))
            .Prepend(Path.Combine(repositoryRoot, "README.md"));

        return candidates
            .Where(File.Exists)
            .Select(path => Path.GetRelativePath(repositoryRoot, path).Replace('\\', '/'))
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToArray();
    }

    // Only csharp fences: shell and json blocks have no compiler here and would only inflate the remainder.
    public static IReadOnlyList<IReadOnlyList<string>> Blocks(string path)
    {
        var blocks = new List<IReadOnlyList<string>>();
        var current = new List<string>();
        var inside = false;

        foreach (var line in File.ReadAllLines(path))
        {
            var trimmed = line.Trim();

            if (!inside)
            {
                if (LanguageOf(trimmed) is "csharp" or "cs")
                {
                    inside = true;
                    current = [];
                }

                continue;
            }

            if (trimmed == "```")
            {
                inside = false;
                blocks.Add(current);
                continue;
            }

            current.Add(line);
        }

        if (inside)
        {
            throw new InvalidOperationException(
                $"{path} opens a C# block that is never closed, so its blocks cannot be counted.");
        }

        return blocks;
    }

    public static int BlockCount(string repositoryRoot) => Files(repositoryRoot)
        .Sum(file => Blocks(Path.Combine(repositoryRoot, file)).Count);

    // A fence may carry attributes after its language, so only the first word counts.
    private static string? LanguageOf(string trimmed)
    {
        const string Fence = "```";

        if (!trimmed.StartsWith(Fence, StringComparison.Ordinal))
            return null;

        var info = trimmed[Fence.Length..].Trim();
        var space = info.IndexOf(' ');

        return space < 0 ? info : info[..space];
    }

    public static (IReadOnlyList<string> Usings, IReadOnlyList<string> Body) Read(
        string repositoryRoot, ReadmeSample sample)
    {
        var path = Path.Combine(repositoryRoot, sample.Readme.Replace('/', Path.DirectorySeparatorChar));
        var blocks = Blocks(path);

        if (sample.Index >= blocks.Count)
        {
            throw new InvalidOperationException(
                $"{sample} does not exist: that file carries {blocks.Count} C# block(s).");
        }

        return Split(blocks[sample.Index]);
    }

    // Read by the compiler's parser, so a using statement in code is not counted as an import.
    public static IReadOnlyList<string> NamespacesIn(string source)
        => Directives(CSharpSyntaxTree.ParseText(source)).Select(Imported).ToArray();

    private static IEnumerable<UsingDirectiveSyntax> Directives(SyntaxTree tree)
        => tree.GetRoot().DescendantNodes().OfType<UsingDirectiveSyntax>();

    private static string Imported(UsingDirectiveSyntax directive)
    {
        var imported = directive.NamespaceOrType.ToString();

        if (directive.Alias is { } alias)
            imported = $"{alias.Name} = {imported}";

        return directive.StaticKeyword.IsKind(SyntaxKind.StaticKeyword) ? $"static {imported}" : imported;
    }

    // Imports end at the first directive with a comment or pragma around it; everything after stays in the
    // body, where the comparison with the copy sees it.
    internal static (IReadOnlyList<string> Usings, IReadOnlyList<string> Body) Split(
        IReadOnlyList<string> block)
    {
        var source = string.Join('\n', block);
        var imports = Directives(CSharpSyntaxTree.ParseText(source))
            .TakeWhile(directive => directive.GetLeadingTrivia().Concat(directive.GetTrailingTrivia()).All(IsBlank))
            .ToArray();

        var bodyStart = imports.Length == 0 ? 0 : imports[^1].Span.End;
        return (imports.Select(Imported).ToArray(), source[bodyStart..].Split('\n'));
    }

    private static bool IsBlank(SyntaxTrivia trivia)
        => trivia.IsKind(SyntaxKind.WhitespaceTrivia) || trivia.IsKind(SyntaxKind.EndOfLineTrivia);
}
