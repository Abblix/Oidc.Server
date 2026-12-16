// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.DependencyInjection.UnitTests;

public class DecorateKeyedWithHttpClientTests
{
    private const string TestKey = "TestKey";
    private const string ExampleUrl = "http://example.com";

    public interface ITestFetcher
    {
        string Fetch(string url);
    }

    public class TestFetcher : ITestFetcher
    {
        public string Fetch(string url) => $"Fetched: {url}";
    }

    public class CachingTestFetcherDecorator : ITestFetcher
    {
        private readonly ITestFetcher _inner;

        public CachingTestFetcherDecorator(ITestFetcher inner)
        {
            _inner = inner;
        }

        public string Fetch(string url)
        {
            var result = _inner.Fetch(url);
            return $"Cached({result})";
        }
    }

    [Fact]
    public void DecorateKeyed_WithTransientService_ShouldFindUnkeyedService()
    {
        var services = new ServiceCollection();

        // Register service as Transient (AddHttpClient registers as Transient)
        services.AddTransient<ITestFetcher, TestFetcher>();

        var exception = Record.Exception(() =>
        {
            services.DecorateKeyed<ITestFetcher, CachingTestFetcherDecorator>(TestKey);
        });

        Assert.Null(exception);

        var serviceProvider = services.BuildServiceProvider();
        var keyedService = serviceProvider.GetRequiredKeyedService<ITestFetcher>(TestKey);
        Assert.NotNull(keyedService);
        Assert.IsType<CachingTestFetcherDecorator>(keyedService);
    }

    [Fact]
    public void DecorateKeyed_WithTransientService_ShouldCreateWorkingDecorator()
    {
        var services = new ServiceCollection();

        services.AddTransient<ITestFetcher, TestFetcher>();

        services.DecorateKeyed<ITestFetcher, CachingTestFetcherDecorator>(TestKey);

        var serviceProvider = services.BuildServiceProvider();
        var keyedService = serviceProvider.GetRequiredKeyedService<ITestFetcher>(TestKey);
        var result = keyedService.Fetch(ExampleUrl);

        Assert.Equal($"Cached(Fetched: {ExampleUrl})", result);
    }

    [Fact]
    public void DecorateKeyed_WithoutBaseService_ShouldThrowMeaningfulException()
    {
        var services = new ServiceCollection();

        var exception = Assert.Throws<System.InvalidOperationException>(() =>
        {
            services.DecorateKeyed<ITestFetcher, CachingTestFetcherDecorator>(TestKey);
        });

        Assert.Contains("No service of type", exception.Message);
        Assert.Contains("ITestFetcher", exception.Message);
        Assert.Contains(TestKey, exception.Message);
    }
}
