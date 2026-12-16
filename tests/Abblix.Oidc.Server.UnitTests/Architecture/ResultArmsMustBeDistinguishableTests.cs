// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Architecture;

// A union matches its content by type, so related arms read a failure as a success, and no generic
// constraint forbids them. Reflection, since this suite's Roslyn cannot parse the union declaration.
public class ResultArmsMustBeDistinguishableTests
{
    private static IReadOnlyList<Type> ResultPairs(IEnumerable<Assembly> assemblies)
    {
        var found = new HashSet<Type>();

        foreach (var mentioned in assemblies.SelectMany(LoadableTypes).SelectMany(TypesMentionedBy))
            Collect(mentioned, found);

        return found.ToArray();
    }

    private const BindingFlags AllDeclared = BindingFlags.Public | BindingFlags.NonPublic
        | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

    private static Type[] LoadableTypes(Assembly assembly)
    {
        try
        {
            return assembly.GetTypes();
        }
        catch (ReflectionTypeLoadException e)
        {
            return e.Types.Where(t => t is not null).ToArray()!;
        }
    }

    private static IEnumerable<Type> TypesMentionedBy(Type type)
    {
        var members = type.GetMethods(AllDeclared).Cast<MethodBase>().Concat(type.GetConstructors(AllDeclared));

        return type.GetFields(AllDeclared).Select(field => field.FieldType)
            .Concat(type.GetProperties(AllDeclared).Select(property => property.PropertyType))
            .Concat(members.SelectMany(TypesMentionedBy));
    }

    private static IEnumerable<Type> TypesMentionedBy(MethodBase method)
    {
        if (method is MethodInfo info)
            yield return info.ReturnType;

        foreach (var parameter in method.GetParameters())
            yield return parameter.ParameterType;

        // A pair used only to hold an intermediate value appears nowhere in a signature.
        foreach (var local in LocalTypes(method))
            yield return local;
    }

    private static Type[] LocalTypes(MethodBase method)
    {
        try
        {
            return method.GetMethodBody()?.LocalVariables.Select(local => local.LocalType).ToArray() ?? [];
        }
        catch (Exception)
        {
            // Abstract and generated members have no body to read.
            return [];
        }
    }

    private static void Collect(Type? type, HashSet<Type> found, int depth = 0)
    {
        if (type is null || depth > 8) return;

        if (type.IsByRef || type.IsPointer || type.IsArray)
        {
            Collect(type.GetElementType(), found, depth + 1);
            return;
        }

        if (!type.IsGenericType) return;

        if (type.GetGenericTypeDefinition() == typeof(Result<,>) && !type.ContainsGenericParameters)
            found.Add(type);

        foreach (var argument in type.GetGenericArguments())
            Collect(argument, found, depth + 1);
    }

    private static bool ArmsCollide(Type pair)
    {
        var arms = pair.GetGenericArguments();
        return arms[0].IsAssignableFrom(arms[1]) || arms[1].IsAssignableFrom(arms[0]);
    }

    private static string Describe(Type pair)
    {
        var arms = pair.GetGenericArguments();
        return $"Result<{arms[0].FullName}, {arms[1].FullName}>";
    }

    [Fact]
    public void NoResultPairHasArmsThatStandInForEachOther()
    {
        var offences = ResultPairs(BuiltAssemblies.All)
            .Where(ArmsCollide)
            .Select(Describe)
            .Order(StringComparer.Ordinal)
            .ToArray();

        Assert.True(
            offences.Length == 0,
            "A result was built from two arms that cannot be told apart, so a failure reads as a success:"
            + Environment.NewLine
            + string.Join(Environment.NewLine, offences));
    }

    // Named assemblies rather than a count: a run that builds this suite alone produces fewer of them than
    // a whole-solution build. A wrong root or a walk that stopped matching would pass the test above.
    [Fact]
    public void TheWalkReachesTheAssembliesAndFindsPairs()
    {
        var assemblies = BuiltAssemblies.All;
        var names = assemblies.Select(assembly => assembly.GetName().Name).ToArray();

        Assert.Contains("Abblix.Utils", names);
        Assert.Contains("Abblix.Oidc.Server", names);

        var pairs = ResultPairs(assemblies);
        Assert.True(pairs.Count > 20, $"only {pairs.Count} result pairs found - did the walk stop matching?");

        // A pair the library certainly carries, named so the walk cannot pass by finding only strangers.
        Assert.Contains(pairs, p => Describe(p).Contains("AuthorizedGrant", StringComparison.Ordinal));
    }

    // Synthetic pairs, since a planted one would have to be removed again. The identical shape stays
    // although the compiler refuses it, to notice if that stops.
    [Theory]
    [InlineData(typeof(Result<string, string>))]
    [InlineData(typeof(Result<CollisionBase, CollisionDerived>))]
    [InlineData(typeof(Result<CollisionDerived, CollisionBase>))]
    [InlineData(typeof(Result<ICollisionMarker, CollisionCarrier>))]
    [InlineData(typeof(Result<object, CollisionBase>))]
    public void TheCheckReportsCollidingArms(Type pair) => Assert.True(ArmsCollide(pair));

    [Theory]
    [InlineData(typeof(Result<CollisionBase, ICollisionMarker>))]
    [InlineData(typeof(Result<string, int>))]
    [InlineData(typeof(Result<CollisionDerived, CollisionCarrier>))]
    public void TheCheckLeavesDistinguishableArmsAlone(Type pair) => Assert.False(ArmsCollide(pair));

    [Fact]
    public void TheShapesThisCheckCannotSee()
    {
        // Unseen: pairs in unbuilt files or projects, pairs with open type parameters, and a collision that
        // only some instantiations of a generic method have. A statement of scope rather than a check.
        Assert.True(true);
    }

    private interface ICollisionMarker;

    private record CollisionBase(string Text);

    private record CollisionDerived(string Text) : CollisionBase(Text);

    private record CollisionCarrier(string Text) : ICollisionMarker;
}
