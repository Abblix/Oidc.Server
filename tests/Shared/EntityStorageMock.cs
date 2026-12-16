// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

// Spelled out rather than left to ImplicitUsings, because this file is compiled into suites that do not enable it.
using System;
using System.Linq;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features.Storages;
using Moq;

namespace Abblix.Tests.Shared;

// Strict, so a member not forwarded here throws rather than answering a default that reads as a real answer:
// add new IEntityStorage members below. A test's later Setup of a call is answered before the forwarding one.
public static class EntityStorageMock
{
    private static readonly MethodInfo AroundOfResult = typeof(TypedCompletion)
        .GetMethod(nameof(TypedCompletion.AroundAsync), BindingFlags.Public | BindingFlags.Static)!;

    public static Mock<IEntityStorage> Over(IEntityStorage inner)
    {
        var mock = new Mock<IEntityStorage>(MockBehavior.Strict);
        var forward = new InvocationFunc(invocation => Forward(inner, invocation));

        mock.Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<CancellationToken?>()))
            .Returns(forward);

        mock.Setup(s => s.GetAsync<It.IsAnyType>(It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<CancellationToken?>()))
            .Returns(forward);

        mock.Setup(s => s.TrySetIfAbsentAsync(
                It.IsAny<string>(),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<CancellationToken?>()))
            .Returns(forward);

        mock.Setup(s => s.TryReplaceAsync(
                It.IsAny<string>(),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<CancellationToken?>()))
            .Returns(forward);

        mock.Setup(s => s.TryExtendAsync(It.IsAny<string>(), It.IsAny<StorageOptions>(), It.IsAny<CancellationToken?>()))
            .Returns(forward);

        mock.Setup(s => s.RemoveAsync(It.IsAny<string>(), It.IsAny<CancellationToken?>()))
            .Returns(forward);

        return mock;
    }

    public static InvocationFunc Before(IEntityStorage inner, Func<IInvocation, Task> step)
        => new(invocation => Around(invocation, async () =>
        {
            await step(invocation);
            return await ResultOf(invocation, Forward(inner, invocation));
        }));

    public static InvocationFunc After(IEntityStorage inner, Func<IInvocation, object?, Task> step)
        => new(invocation => Around(invocation, async () =>
        {
            var result = await ResultOf(invocation, Forward(inner, invocation));
            await step(invocation, result);
            return result;
        }));

    // Moq reports the closed method, so a generic member reaches the inner storage with its type argument.
    private static object Forward(IEntityStorage inner, IInvocation invocation)
    {
        try
        {
            return invocation.Method.Invoke(inner, invocation.Arguments.ToArray())!;
        }
        catch (TargetInvocationException exception) when (exception.InnerException is { } thrown)
        {
            ExceptionDispatchInfo.Capture(thrown).Throw();
            throw;
        }
    }

    private static object Around(IInvocation invocation, Func<Task<object?>> body)
    {
        var returnType = invocation.Method.ReturnType;
        if (returnType == typeof(Task))
            return body();

        return AroundOfResult.MakeGenericMethod(returnType.GetGenericArguments()[0]).Invoke(null, [body])!;
    }

    // Public inside a private type, so reflection finds it without crossing an access modifier.
    private static class TypedCompletion
    {
        public static async Task<T> AroundAsync<T>(Func<Task<object?>> body) => (T)(await body())!;
    }

    // Read through the declared return type: the inner storage's task may be of a derived type.
    private static async Task<object?> ResultOf(IInvocation invocation, object call)
    {
        var task = (Task)call;
        await task;

        var returnType = invocation.Method.ReturnType;
        return returnType == typeof(Task) ? null : returnType.GetProperty(nameof(Task<object>.Result))!.GetValue(task);
    }
}
