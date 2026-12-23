# Abblix.AuthZEN.Server

A policy decision point of the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) for ASP.NET Core, as Minimal API route handlers. You write the policy; the library reads the requests, checks them, and writes the answers.

It serves access evaluation, batch evaluations and the metadata document. Resource search, action search and subject search are each served only when you register them, and the metadata names exactly the searches you registered (section 9.1.1).

Every release runs the OpenID Foundation conformance plans for the Authorization API 1.0 against this server, and a failing plan stops the release.

## Install

```bash
dotnet add package Abblix.AuthZEN.Server
```

## Map the endpoints

```csharp
using Abblix.AuthZen.Server;

var builder = WebApplication.CreateBuilder(args);

// Add the authentication your enforcement points use, such as bearer tokens
builder.Services.AddAuthorization();
builder.Services.AddAuthZen<DocumentPolicy>()
    .Configure(options => options.PolicyDecisionPoint = "https://pdp.example.com");

// Each search is served only when it is registered
builder.Services.AddAuthZenResourceSearch<DocumentPolicy>();
builder.Services.AddAuthZenActionSearch<DocumentPolicy>();

var app = builder.Build();

app.UseAuthZenRequestId();
app.MapAuthZenEndpoints().RequireAuthorization();
app.MapAuthZenMetadata().AllowAnonymous();

app.Run();
```

`PolicyDecisionPoint` is the identifier of your decision point: an https URL without query, fragment or trailing slash. The metadata names the endpoints under it, so it has to be an address the application answers at. It is checked when the host starts. For an identifier with a path, such as `https://pdp.example.com/realm1`, map the operations under that path with `app.MapGroup("/realm1").MapAuthZenEndpoints()`; the metadata document is then served at `/.well-known/authzen-configuration/realm1`.

The specification requires the `X-Request-ID` of a request on its response (section 10.1.3). The endpoints echo it on their own answers, wherever you map them, and refuse one that is not printable ASCII with `400`. `UseAuthZenRequestId` does the same for what your pipeline answers before an endpoint runs, such as authentication and rate limiting, on the API paths at the root and under the identifier's path; register it above the middleware that can answer there.

## Write the policy

```csharp
using Abblix.AuthZen;
using Abblix.AuthZen.Server;

public sealed class DocumentPolicy : IPolicyDecisionPoint, IResourceSearch, IActionSearch
{
    public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken)
        => ValueTask.FromResult<PdpRefusal?>(
            question.Resource.Type == "document" ? null : new PdpRefusal(400, "Only documents are decided here."));

    public Task<AuthZenDecision> EvaluateAsync(
        AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
        => Task.FromResult(new AuthZenDecision { Decision = action.Name == "can_read" });

    public ValueTask<PdpRefusal?> ScreenAsync(ResourceSearchQuestion question, CancellationToken cancellationToken)
        => ValueTask.FromResult<PdpRefusal?>(null);

    public Task<ResourceSearchAnswer> SearchAsync(
        ResourceSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ResourceSearchAnswer(
            question.ResourceType == "document" ? [new AuthZenEntity { Type = "document", Id = "1" }] : [],
            Context: null));

    public ValueTask<PdpRefusal?> ScreenAsync(ActionSearchQuestion question, CancellationToken cancellationToken)
        => ValueTask.FromResult<PdpRefusal?>(null);

    public Task<ActionSearchAnswer> SearchAsync(ActionSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ActionSearchAnswer([new AuthZenAction { Name = "can_read" }], Context: null));
}
```

A question is screened before anything is decided. A refusal from `ScreenAsync` is an HTTP error with your message, so nothing is decided; its status is an error, from 400 to 599. In a batch every question is screened first, so the batch is refused whole. A denial is not a refusal: it is a `200` answer with `"decision": false`.

To report an error for one item of a batch (section 7.2.1), admit the question in `ScreenAsync` and return a false decision whose `Context` carries the error.

The policy is resolved per request, so it can keep what it read while it answers a batch. A search returns the whole result; the library pages it.

If your policy throws, the answer is a `500` with a fixed message, and the exception is logged once. It does not reach your exception handler, and its text never reaches the caller. A request the caller abandoned, and a `BadHttpRequestException`, keep their own meaning.

## Searches

| Search | Interface | Registered with |
|---|---|---|
| Resource search (section 8.5) | `IResourceSearch` | `AddAuthZenResourceSearch<T>()` |
| Action search (section 8.6) | `IActionSearch` | `AddAuthZenActionSearch<T>()` |
| Subject search (section 8.4) | `ISubjectSearch` | `AddAuthZenSubjectSearch<T>()` |

Each has its own `ScreenAsync`, where you refuse a search you will not consider, and `SearchAsync`. One class may implement several. Register before the endpoints are mapped. Subject search discloses who holds access, and not only whether one named subject does, so refuse in its `ScreenAsync` a caller who may not list subjects.

## Options

| Option | Default | Meaning |
|---|---|---|
| `MaxEvaluations` | 100 | The largest batch; a larger one is refused with `400` (section 11.7) |
| `MaxPageSize` | none | The most results of one search answer (sections 8.2 and 11.7) |
| `Capabilities` | none | Capability URNs published in the metadata |
| `MetadataSigningKey` | none | Signs the metadata (section 9.1.3); you publish the public key |
| `MetadataLifetime` | one hour | The `Cache-Control` of the metadata response |

With `MaxPageSize` set, a longer answer is cut into pages with a token even when the caller asked for none, and a larger limit is lowered to it. A caller that ignores pages then misses results.

## Where the server is stricter than the specification

- An empty or blank `type`, `id` or action `name` is refused as missing.
- An unknown `evaluations_semantic` is refused even when `evaluations` is empty.
- A batch item that cannot be asked about, because an attribute is missing or the policy refuses the question, refuses the whole batch, although section 7.2.1 allows an error per item. No decision is drawn before every item has been read and screened.
- An identifier ending in a slash is refused at start-up: the endpoint paths are appended to it.
- A search request changed between pages, or a page token sent to another search, is refused.

## What your application still has to do

- Terminate TLS, in the application or in a proxy in front of it (section 11.1).
- Authenticate the caller and decide who may ask (sections 11.2 and 11.3). The library maps the routes and returns them for your policies. The specification recommends OAuth 2.0 for this (section 2).
- Return in search results only entities of the type searched for (section 8.3).

## What is not covered

- Signing of the decisions themselves (section 11.6, optional) is not implemented.
- Numbers beyond double precision are passed through as sent, in both directions (section 11.5): from a request to your policy, and from your policy's `context` to the caller.
- A `null` inside `context` or `properties` is written as given.
- `options`, `page.properties` and unknown members do not reach your policy.
- One application serves one decision point identifier.

## License

Abblix.AuthZEN.Server is licensed under the [Apache License 2.0](https://github.com/Abblix/Oidc.Server/blob/master/LICENSES/Apache-2.0.txt).

## Contacts

- General inquiries: [info@abblix.com](mailto:info@abblix.com)
- Support and security reports: [support@abblix.com](mailto:support@abblix.com)
