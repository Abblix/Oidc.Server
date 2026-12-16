// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Utils.UnitTests;

// The hierarchy helpers are public members of a published package, retained on purpose although nothing in this
// library calls them.
public class EnumerableExtensionsTests
{
    private sealed class Node(string name, Node? parent = null)
    {
        public string Name { get; } = name;
        public Node? Parent { get; set; } = parent;
        public List<Node> Children { get; } = [];
    }

    [Fact]
    public void TravelUp_YieldsTheItemThenEveryAncestor()
    {
        var root = new Node("root");
        var middle = new Node("middle", root);
        var leaf = new Node("leaf", middle);

        var path = leaf.TravelUp(node => node.Parent).Select(node => node.Name);

        Assert.Equal(["leaf", "middle", "root"], path);
    }

    // A node that is its own parent is how a badly built hierarchy spells the top: without the guard a caller
    // enumerating it hangs instead of failing.
    [Fact]
    public void TravelUp_StopsAtANodeThatIsItsOwnParent()
    {
        var root = new Node("root");
        root.Parent = root;

        Assert.Equal(["root"], root.TravelUp(node => node.Parent).Select(node => node.Name));
    }

    [Fact]
    public void FlattenTree_FromRoots_WalksBreadthFirst()
    {
        var a = new Node("a");
        var b = new Node("b");
        a.Children.Add(new Node("a1"));
        a.Children.Add(new Node("a2"));
        b.Children.Add(new Node("b1"));
        a.Children[0].Children.Add(new Node("a1x"));

        var flat = new[] { a, b }.FlattenTree(node => node.Children).Select(node => node.Name);

        // Breadth-first, so every node of one depth precedes any node of the next.
        Assert.Equal(["a", "b", "a1", "a2", "b1", "a1x"], flat);
    }

    [Fact]
    public void FlattenTree_FromASingleRoot_WalksBreadthFirst()
    {
        var root = new Node("root");
        root.Children.Add(new Node("first"));
        root.Children.Add(new Node("second"));
        root.Children[0].Children.Add(new Node("deep"));

        var flat = root.FlattenTree(node => node.Children).Select(node => node.Name);

        Assert.Equal(["root", "first", "second", "deep"], flat);
    }

    [Fact]
    public void FlattenTree_OfNothing_YieldsNothing()
        => Assert.Empty(((IEnumerable<Node>?)null).FlattenTree(node => node.Children));

    [Fact]
    public void EnqueueAll_AppendsInOrder()
    {
        var queue = new Queue<string>();
        queue.Enqueue("first");

        queue.EnqueueAll(["second", "third"]);

        Assert.Equal(["first", "second", "third"], queue);
    }

    // The flatten overloads pass a possibly-null root set straight through.
    [Fact]
    public void EnqueueAll_OfNothing_LeavesTheQueueAlone()
    {
        var queue = new Queue<string>();
        queue.Enqueue("only");

        queue.EnqueueAll(null);

        Assert.Equal(["only"], queue);
    }

    [Fact]
    public void FindDuplicates_YieldsEachRepeatInTheOrderItIsReached()
    {
        Assert.Equal(["b", "a", "b"], new[] { "a", "b", "b", "a", "c", "b" }.FindDuplicates());
    }

    [Fact]
    public void FindDuplicates_ComparesWithTheComparerGiven()
    {
        Assert.Equal(["A"], new[] { "a", "A" }.FindDuplicates(StringComparer.OrdinalIgnoreCase));
        Assert.Empty(new[] { "a", "A" }.FindDuplicates(StringComparer.Ordinal));
    }

    // A caller refusing an input on its first repeat must not have the rest of it read.
    [Fact]
    public void FindDuplicates_ReadsNoFurtherThanTheRepeatTaken()
    {
        var read = new List<int>();
        IEnumerable<int> Source()
        {
            foreach (var item in new[] { 1, 2, 1, 3, 4 })
            {
                read.Add(item);
                yield return item;
            }
        }

        Assert.Equal(1, Source().FindDuplicates().First());
        Assert.Equal([1, 2, 1], read);
    }
}
