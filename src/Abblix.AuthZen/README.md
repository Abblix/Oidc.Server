# Abblix.AuthZEN

The messages of the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) for .NET: the requests and responses of access evaluation, batch evaluations and the subject, resource and action searches, the policy decision point metadata, and the JSON settings that read and write them.

Both sides of the protocol share this package, and it has no dependency on ASP.NET Core. You normally install one of these instead, and get this one with it:

- [Abblix.AuthZEN.Server](https://www.nuget.org/packages/Abblix.AuthZEN.Server) makes an ASP.NET Core application the policy decision point, the side that decides.
- [Abblix.AuthZEN.Client](https://www.nuget.org/packages/Abblix.AuthZEN.Client) asks a policy decision point, the side that enforces.

## Install

```bash
dotnet add package Abblix.AuthZEN
```

## What the types keep to

`AuthZenJson.Options` is the serializer setting both sides use, whatever the host configures for its own JSON. Member names are matched exactly, a repeated member name is refused (section 11.5), a null is omitted, unknown members are ignored, and an integer is a JSON number of integral value, so `1.0` is one and `"1"` is not (section 10.1.1).

`AuthZenPaths` holds the default paths of the HTTPS binding (section 10.1) and the well-known path of the metadata (section 9.2).

## License

Abblix.AuthZEN is licensed under the [Apache License 2.0](https://github.com/Abblix/Oidc.Server/blob/master/LICENSES/Apache-2.0.txt).

## Contacts

- General inquiries: [info@abblix.com](mailto:info@abblix.com)
- Support and security reports: [support@abblix.com](mailto:support@abblix.com)
