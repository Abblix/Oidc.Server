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

## Options

| Option | Default | Meaning |
|---|---|---|
| `PolicyDecisionPoint` | none | The identifier whose metadata names the endpoints; set this or `Endpoints` |
| `Endpoints` | none | Fixed addresses, for a client that reads no metadata; `AuthZenEndpoints.AtDefaultPaths` gives the default paths |
| `SignedMetadata` | none | The issuer and keys you trust for signed metadata; unsigned metadata is then refused unless you set `Required` to `false` |
| `MetadataLifetime` | one hour | How long metadata is reused when its `Cache-Control` says nothing |
| `Timeout` | ten seconds | The deadline of one call; reading the metadata has as long again. It cannot be turned off, and stops a little under fifty days |
| `AllowHttp` | `false` | Admits addresses without TLS, for a network that secures them by other means |

The client that asks for decisions is named `AuthZenDecisionTransport.HttpClientName`, and the metadata is read with a separate one, `AuthZenMetadataTransport.HttpClientName`, so the handlers you add to the decision client do not run for the metadata address.

Both follow no redirect and keep no cookie: a redirected decision request is `AuthZenRefused`, and redirected metadata is `AuthZenUndiscovered`. Set a proxy or a client certificate with `UseSocketsHttpHandler`, on the builder `AddAuthZenClient` returns or in `ConfigureHttpClientDefaults`, and redirects and cookies stay off. A `SocketsHttpHandler` put in before the registration or through the defaults is kept, with redirects and cookies off and connections pooled for two minutes, and a primary handler of another type is replaced. If you put your own primary handler in place after the registration, turn redirects and cookies off on it and give its connections a pooled lifetime, so that DNS changes are followed.

What your own message handlers throw reaches the caller, except an `HttpRequestException` or a cancellation the caller did not ask for, which become outcomes.

## Choices to know about

- When the metadata names no address for an operation, the client answers `AuthZenUnsupported` rather than guessing the default path: section 9.1.1 makes the absence the signal that the operation is missing, while section 10.1 suggests the default path. Set `Endpoints` if you need the defaults.
- Without `SignedMetadata`, a signature on the metadata is not read. With it, a signature that does not verify is refused, and so is metadata that carries none, unless `Required` is `false`.

## License

Abblix.AuthZEN.Client is licensed under the [Apache License 2.0](https://github.com/Abblix/Oidc.Server/blob/master/LICENSES/Apache-2.0.txt).

## Contacts

- General inquiries: [info@abblix.com](mailto:info@abblix.com)
- Support and security reports: [support@abblix.com](mailto:support@abblix.com)
