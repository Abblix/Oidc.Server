# Abblix.AuthZEN.Server

A policy decision point of the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) for ASP.NET Core, as Minimal API route handlers. You write the policy; the library reads the requests, checks them, and writes the answers.

It serves access evaluation, batch evaluations, resource search, action search and the metadata document. Subject search is served only when you register it, because it discloses who holds access and not only whether one named subject does.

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

var app = builder.Build();

app.UseAuthZenRequestId();
app.MapAuthZenEndpoints().RequireAuthorization();
app.MapAuthZenMetadata().AllowAnonymous();

app.Run();
```

`PolicyDecisionPoint` is the identifier of your decision point: an https URL without query, fragment or trailing slash. The metadata names the endpoints under it, so it has to be an address the application answers at. It is checked when the host starts. For an identifier with a path, such as `https://pdp.example.com/realm1`, map the operations under that path with `app.MapGroup("/realm1").MapAuthZenEndpoints()`; the metadata document is then served at `/.well-known/authzen-configuration/realm1`.

`UseAuthZenRequestId` copies the `X-Request-ID` of a request onto its response, and refuses one that is not printable ASCII with `400`. Register it above the middleware that can answer before the endpoints do, such as authentication and rate limiting.

## Write the policy

```csharp
using Abblix.AuthZen;
using Abblix.AuthZen.Server;

public sealed class DocumentPolicy : IPolicyDecisionPoint
{
    public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken)
        => ValueTask.FromResult<PdpRefusal?>(
            question.Resource.Type == "document" ? null : new PdpRefusal(400, "Only documents are decided here."));

    public Task<AuthZenDecision> EvaluateAsync(
        AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
        => Task.FromResult(new AuthZenDecision { Decision = action.Name == "can_read" });

    public Task<ActionSearchAnswer> SearchActionsAsync(AuthZenQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ActionSearchAnswer([new AuthZenAction { Name = "can_read" }], Context: null));

    public ValueTask<PdpRefusal?> ScreenResourceSearchAsync(
        ResourceSearchQuestion question, CancellationToken cancellationToken)
        => ValueTask.FromResult<PdpRefusal?>(null);

    public Task<ResourceSearchAnswer> SearchResourcesAsync(
        ResourceSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ResourceSearchAnswer(
            question.ResourceType == "document" ? [new AuthZenEntity { Type = "document", Id = "1" }] : [],
            Context: null));
}
```

A question is screened before anything is decided. A refusal from `ScreenAsync` is an HTTP error with your message, so nothing is decided. In a batch every question is screened first, so the batch is refused whole. A denial is not a refusal: it is a `200` answer with `"decision": false`.

The policy is resolved per request, so it can keep what it read while it answers a batch. A search method returns the whole result; the library pages it.

## Options

| Option | Default | Meaning |
|---|---|---|
| `MaxEvaluations` | 100 | The largest batch; a larger one is refused with `400` (section 11.7) |
| `Capabilities` | none | Capability URNs published in the metadata |
| `MetadataSigningKey` | none | Signs the metadata (section 9.1.3); you publish the public key |
| `MetadataLifetime` | one hour | The `Cache-Control` of the metadata response |

To serve the subject search, implement `ISubjectSearch` and register it with `AddAuthZenSubjectSearch<T>()` before the endpoints are mapped. Its `ScreenAsync` is where you refuse a caller who may not list subjects.

## Where the server is stricter than the specification

- A batch item that cannot be asked about, because an attribute is missing or the policy refuses the question, refuses the whole batch, although section 7.2.1 allows an error per item. No decision is drawn before every item has been read and screened.
- An identifier ending in a slash is refused at start-up: the endpoint paths are appended to it.
- A search request changed between pages is refused.

## What your application still has to do

- Terminate TLS, in the application or in a proxy in front of it (section 11.1).
- Authenticate the caller and decide who may ask (sections 11.2 and 11.3). The library maps the routes and returns them for your policies.
- Return in search results only entities of the type searched for (section 8.3).

## What is not covered

- Signing of the decisions themselves (section 11.6, optional) is not implemented.
- Numbers beyond double precision and unpaired surrogates in the `properties` and `context` of an evaluation, a batch or an unpaged search reach your policy as sent.

## License

Abblix.AuthZEN.Server is licensed under the [Apache License 2.0](https://github.com/Abblix/Oidc.Server/blob/master/LICENSES/Apache-2.0.txt).

## Contacts

- General inquiries: [info@abblix.com](mailto:info@abblix.com)
- Support and security reports: [support@abblix.com](mailto:support@abblix.com)
