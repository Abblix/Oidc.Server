# Abblix.AuthZEN.Client

A .NET client of a policy decision point that speaks the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html): access evaluation, batch evaluations, and the subject, resource and action searches. It finds the endpoints in the decision point's metadata, or uses the addresses you give it.

A denial and a failure to get an answer are different outcomes, so a timeout or a broken response is not read as permission.

## Install

```bash
dotnet add package Abblix.AuthZEN.Client
```

## Ask a decision point

```csharp
using Abblix.AuthZen;
using Abblix.AuthZen.Client;

var builder = WebApplication.CreateBuilder(args);

// Your own handler, adding the credentials the decision point expects
builder.Services.AddTransient<AccessTokenHandler>();
builder.Services.AddAuthZenClient(options => options.PolicyDecisionPoint = "https://pdp.example.com")
    .AddHttpMessageHandler<AccessTokenHandler>();

var app = builder.Build();

app.MapGet("/documents/{id}", async (string id, IAuthZenClient client, CancellationToken cancellationToken) =>
{
    var outcome = await client.EvaluateAsync(
        new AccessEvaluationRequest
        {
            Subject = new AuthZenEntity { Type = "user", Id = "alice@example.com" },
            Action = new AuthZenAction { Name = "can_read" },
            Resource = new AuthZenEntity { Type = "document", Id = id },
        },
        cancellationToken: cancellationToken);

    return outcome is AuthZenOutcome<AuthZenDecision>.Answered { Answer.Decision: true }
        ? Results.Ok()
        : Results.StatusCode(StatusCodes.Status403Forbidden);
});

app.Run();
```

Permit only on `Answered` with `Decision` set to `true`. Nothing else permits:

| Outcome | Meaning |
|---|---|
| `Answered` | The decision point answered, and the answer fits the request |
| `AuthZenRefused` | An error status: the request was not evaluated |
| `AuthZenTimedOut` | No answer came in time |
| `AuthZenUnreachable` | The exchange failed in transport |
| `AuthZenMalformed` | A success status with a body that does not answer the request |
| `AuthZenUnsupported` | The decision point has no endpoint for this operation, so nothing was sent |
| `AuthZenUndiscovered` | The metadata could not be obtained or must not be used |

A search returns one page. While `NextToken` of the page is not empty, send the same request again with that token in `page.token`.

The client keeps nothing of a call, so one instance serves all of them and can be held for as long as the application runs.

## What the client refuses to send

A request is checked before anything leaves the application, and an `ArgumentException` names the member:

- a subject, resource or action that is missing, or lacks its `type`, `id` or `name`, a blank one being missing; a searched entity needs only its `type` (sections 8.4.1 and 8.5.1), and in a batch each item is judged with the defaults applied (section 7.1.1);
- `context`, `properties` or `page.properties` that are not a JSON object (sections 5 and 8.2.1);
- an `evaluations_semantic` other than the three of section 7.1.2.1, or a negative `page.limit` (section 8.2.1);
- a string with an unpaired surrogate, or a `context` or `properties` with a member name repeated, which would not arrive as written (section 11.5).

`context` and `properties` are otherwise sent as given, `null` values included (section 5.1.1 allows them). The client does not look at numbers, so put a large or exact one, such as a 64-bit identifier or a money amount, in a string (section 11.5).

## Credentials of one call

The specification leaves authentication of the caller to the deployment. A message handler, as above, suits a credential of the application's own. When the credential differs from call to call, such as the token of the user being served, pass it with the call:

```csharp
using System.Net.Http.Headers;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;

public sealed class DocumentAccess(IAuthZenClient client)
{
    public async Task<bool> CanReadAsync(string userToken, string documentId, CancellationToken cancellationToken)
    {
        var outcome = await client.EvaluateAsync(
            new AccessEvaluationRequest
            {
                Subject = new AuthZenEntity { Type = "user", Id = "alice@example.com" },
                Action = new AuthZenAction { Name = "can_read" },
                Resource = new AuthZenEntity { Type = "document", Id = documentId },
            },
            new AuthZenCallOptions { Authorization = new AuthenticationHeaderValue("Bearer", userToken) },
            cancellationToken);

        return outcome is AuthZenOutcome<AuthZenDecision>.Answered { Answer.Decision: true };
    }
}
```

`AuthZenCallOptions` also carries the `RequestId` of the call (section 10.1.3); without one, every call gets a new identifier of its own, and calls of one trace are correlated by the `traceparent` header `HttpClient` sends. An API key in a header of its own is a message handler's job.

Give one client one source of credentials, either a handler or the value of each call:

- The call's `Authorization` is set before the message handlers run, so a handler may replace it, as with any `HttpClient`.
- A handler shared by several clients, such as one added through `ConfigureHttpClientDefaults`, has to set the header only when the request has none.
- A call without `Authorization` goes out with whatever a handler or `DefaultRequestHeaders` sets, and the client does not detect a forgotten one.

The credential goes on the request for the decision or the search, never on the one for the metadata. The `HttpClientFactory` log hides header values by default; if you call `RedactLoggedHeaders` with a list of your own, include `Authorization` in it. The metadata may name an address on another host, and the credential goes there: set `Endpoints`, or `SignedMetadata` with `Required` left on, to fix who receives it.

## Several decision points

Register each one under a name. It has its own options, metadata cache and HTTP clients, and the registration without a name stays as it was:

```csharp
using Abblix.AuthZen;
using Abblix.AuthZen.Client;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddAuthZenClient("documents", options => options.PolicyDecisionPoint = "https://documents.example.com");

// The name is also the name of the options, so they can be filled from the container
builder.Services.AddAuthZenClient("billing", _ => { });
builder.Services.AddOptions<AuthZenClientOptions>("billing")
    .Configure<IConfiguration>((options, settings) => options.PolicyDecisionPoint = settings["Billing:DecisionPoint"]);

var app = builder.Build();

app.MapGet("/invoices/{id}", async (
    string id,
    [FromKeyedServices("billing")] IAuthZenClient client,
    CancellationToken cancellationToken) =>
{
    var outcome = await client.EvaluateAsync(
        new AccessEvaluationRequest
        {
            Subject = new AuthZenEntity { Type = "user", Id = "alice@example.com" },
            Action = new AuthZenAction { Name = "can_read" },
            Resource = new AuthZenEntity { Type = "invoice", Id = id },
        },
        cancellationToken: cancellationToken);

    return outcome is AuthZenOutcome<AuthZenDecision>.Answered { Answer.Decision: true }
        ? Results.Ok()
        : Results.StatusCode(StatusCodes.Status403Forbidden);
});

app.Run();
```

A named client is resolved by its name only; `AddAuthZenClient` with a name adds no plain `IAuthZenClient`. Registering one name twice, or the client without a name twice, throws.

## Options

| Option | Default | Meaning |
|---|---|---|
| `PolicyDecisionPoint` | none | The identifier whose metadata names the endpoints; set this or `Endpoints` |
| `Endpoints` | none | Fixed addresses, for a client that reads no metadata; `AuthZenEndpoints.AtDefaultPaths` gives the default paths |
| `SignedMetadata` | none | The issuer and keys you trust for signed metadata; unsigned metadata is then refused unless you set `Required` to `false` |
| `MetadataLifetime` | one hour | How long metadata is reused when the response says nothing about its freshness; `max-age`, or without it `Expires`, each less `Age`, decides otherwise, up to a year, and `no-store` and `no-cache` forbid reuse |
| `Timeout` | ten seconds | The deadline of one call; reading the metadata has as long again. A credential passed with the call is obtained outside it. It cannot be turned off, and stops a little under fifty days |
| `AllowHttp` | `false` | Admits addresses without TLS, for a network that secures them by other means |

The client that asks for decisions is named `AuthZenDecisionTransport.HttpClientName`, and the metadata is read with a separate one, `AuthZenMetadataTransport.HttpClientName`, so the handlers you add to the decision client do not run for the metadata address. For a named registration, `HttpClientNameFor(name)` of the same two classes gives the names.

Both follow no redirect and keep no cookie: a redirected decision request is `AuthZenRefused`, and redirected metadata is `AuthZenUndiscovered`. Set a proxy or a client certificate with `UseSocketsHttpHandler`, and redirects and cookies stay off. The builder `AddAuthZenClient` returns reaches the decision client only: set the metadata client through `services.AddHttpClient(AuthZenMetadataTransport.HttpClientName)`, or set both through `ConfigureHttpClientDefaults`. A `SocketsHttpHandler` put in before the registration or through the defaults is kept, with redirects and cookies off and connections pooled for two minutes, and a primary handler of another type is replaced. If you put your own primary handler in place after the registration, turn redirects and cookies off on it and give its connections a pooled lifetime, so that DNS changes are followed.

A `401` carries its challenge in `WWW-Authenticate`, which `AuthZenRefused` does not hold: read `response.Headers.WwwAuthenticate` in a message handler of your own, added with `AddHttpMessageHandler`.

What your own message handlers throw reaches the caller, except an `HttpRequestException` or a cancellation the caller did not ask for, which become outcomes.

## Choices to know about

- When the metadata names no address for an operation, the client answers `AuthZenUnsupported` rather than guessing the default path: section 9.1.1 makes the absence the signal that the operation is missing, while section 10.1 suggests the default path. Set `Endpoints` if you need the defaults.
- Metadata that does not exist, or cannot be read, gives `AuthZenUndiscovered`; the default paths are not tried in its place. Set `Endpoints` for a decision point that publishes none.
- A page object without `next_token` is `AuthZenMalformed`, because section 8.2.2 requires it, although figure 19 of section 8.2.3, which is not normative, shows one. Read as the last page, it would pass off a part of the results as all of them.
- A batch answer that goes on past the item where the asked semantic stops is `AuthZenMalformed`, so a decision point that evaluates everything and ignores `deny_on_first_deny` or `permit_on_first_permit` is refused rather than trusted.
- With `SignedMetadata` and `Required` left on, only the values the signature covers are used.
- Whenever `SignedMetadata` is set, signed metadata must name this decision point in `policy_decision_point`, which section 9.1.3 does not ask of it.
- Without `SignedMetadata`, a signature on the metadata is not read. With it, a signature that does not verify is refused, and so is metadata that carries none, unless `Required` is `false`.

## License

Abblix.AuthZEN.Client is licensed under the [Apache License 2.0](https://github.com/Abblix/Oidc.Server/blob/master/LICENSES/Apache-2.0.txt).

## Contacts

- General inquiries: [info@abblix.com](mailto:info@abblix.com)
- Support and security reports: [support@abblix.com](mailto:support@abblix.com)
