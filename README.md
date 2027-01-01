<!-- TEMPLATE (EN) BEGIN: BADGES -->

[![GitHub Workflow Status (branch)](https://img.shields.io/github/actions/workflow/status/yylego/kratos-static-auth/release.yml?branch=main&label=BUILD)](https://github.com/yylego/kratos-static-auth/actions/workflows/release.yml?query=branch%3Amain)
[![GoDoc](https://pkg.go.dev/badge/github.com/yylego/kratos-static-auth)](https://pkg.go.dev/github.com/yylego/kratos-static-auth)
[![Coverage Status](https://img.shields.io/coveralls/github/yylego/kratos-static-auth/main.svg)](https://coveralls.io/github/yylego/kratos-static-auth?branch=main)
[![Supported Go Versions](https://img.shields.io/badge/Go-1.26%2B-lightgrey.svg)](https://go.dev/)
[![GitHub Release](https://img.shields.io/github/release/yylego/kratos-static-auth.svg)](https://github.com/yylego/kratos-static-auth/releases)
[![Go Report Card](https://goreportcard.com/badge/github.com/yylego/kratos-static-auth)](https://goreportcard.com/report/github.com/yylego/kratos-static-auth)

<!-- TEMPLATE (EN) CLOSE: BADGES -->

# kratos-static-auth

Static token authentication middleware with pre-configured username-token mapping.

---

<!-- TEMPLATE (EN) BEGIN: LANGUAGE NAVIGATION -->

## CHINESE README

[中文说明](README.zh.md)

<!-- TEMPLATE (EN) CLOSE: LANGUAGE NAVIGATION -->

## Main Features

- 🗺️ **Token Mapping**: Pre-configured username-to-token map based authentication
- 🔑 **Multiple Formats**: Supports simple tokens, Bearer tokens, and Base64 Basic Auth
- 👤 **Username Injection**: Auto-injects authenticated username into request context
- 🪵 **Debug Logs**: One debug message with the auth outcome of each request; the supplied `*slog.Logger` decides if it shows
- ⚙️ **Route Scope**: Selective authentication based on route scope configuration

## Installation

```bash
go get github.com/yylego/kratos-static-auth
```

## Usage

```go
import (
    "log/slog"

    "github.com/go-kratos/kratos/v3/transport/http"
    "github.com/yylego/kratos-auth/authkratos"
    "github.com/yylego/kratos-static-auth/statickratosauth"

    pb "demo-project/api/v1" // the code generated from proto
)

func newHTTPServer(logger *slog.Logger) *http.Server {
    // Except the public Ping, each operation in the proto needs auth
    // NewExclude lists the public ones: a missing one needs auth too, instead of being open to the public
    routeScope := authkratos.NewExclude(pb.OperationDemoPing)
    // Username -> token, read from the config file in a project
    tokens := map[string]string{"admin": "secret-token-123"}

    cfg := statickratosauth.NewConfig(routeScope, tokens).
        WithSimpleEnable(). // Authorization: secret-token-123
        WithBearerEnable(). // Authorization: Bearer secret-token-123
        WithBase64Enable()  // Authorization: Basic base64(admin:secret-token-123)

    return http.NewServer(
        http.Middleware(statickratosauth.NewMiddleware(cfg, logger)),
    )
}
```

Enable just the formats the clients use, not each of the three. `Bearer` and `Basic` are case-insensitive, the token that comes next must match in exact case.

### Protection Limits

- **Hand-attached routes are not covered.** Those added with `srv.HandleFunc`, `srv.HandlePrefix` (static files, downloads, metrics) do not go through Kratos middleware and accept requests without a token. Protect them with `http.Filter`.
- **gRPC streams need one more line.** `grpc.Middleware` covers unary methods and skips streams. Pass the same middleware to `grpc.StreamMiddleware` too: the token is then checked on each message, and `FromContext` finds no username in `stream.Context()`. HTTP streams need no extra setup.
- **The gRPC health check is inside an exclude scope.** Kratos registers it on each gRPC service. When probes send no token, add `grpc_health_v1.Health_Check_FullMethodName` to `NewExclude`.
- **Failed attempts are not limited.** On the public network, add a rate limit / access rules, otherwise passwords can be guessed again and again.
- **Tokens are sent as plain text.** Basic Auth is an encoding, not encryption, so use HTTPS.
- **A token inside web page code is public.** It stops random requests, and does not replace sign-in.

### Changing the Request Field

The token is read from `Authorization` as the default. When the same service has a second sign-in check, pick a different field with `WithFieldName`, so the two do not compete on one field:

```go
cfg := statickratosauth.NewConfig(routeScope, tokens).
    WithFieldName("X-Client-Token"). // X-Client-Token: secret-token-123
    WithSimpleEnable()
```

Avoid underscores in the name, since Nginx drops such fields as the default. With cross-origin requests from web pages, add the new name to the CORS allow list too.

### Startup Checks

`NewMiddleware` panics at startup on a wrong config, so it does not wait to show up as 401 on each request:

- No token type is enabled: enable at least one with `WithSimpleEnable`, `WithBearerEnable`, `WithBase64Enable`.
- No usernames are configured: the common cause is a section missing in the config file, a misspelled name.
- A username has a blank token: it would let `Basic base64(admin:)` pass, which is a login with no password.
- A username is blank: business code would read a blank username that looks authenticated.
- A token has spaces / newlines at its ends, with `WithSimpleEnable` / `WithBearerEnable` in use: HTTP drops them from request fields, so the token matches nothing. The common cause is the newline at the end of a secret file.
- Two usernames end up with the same auth content across the enabled types: it would map to just one of them. Examples: a shared token with `WithSimpleEnable` / `WithBearerEnable`, a simple token that equals `Bearer ` plus the token of the second username, Basic Auth pairs such as `alice:team` + `secret` and `alice` + `team:secret`. With `WithBase64Enable` as the one type, the same password on two usernames is fine. The panic names the two usernames and leaves the token out.

### Custom Errors

A missing token and a token that matches nothing both get `401 UNAUTHORIZED` as the default. To respond with a custom reason, pass a `func(ctx context.Context) *errors.Error` to each of `WithMissingErk(newErk)` and `WithInvalidErk(newErk)`; write a log inside this function when one is wanted. When the function returns `nil`, the request stays rejected with the default 401, and a warning is logged.

### Get the Username in Business Code

```go
func (s *DemoService) Admin(ctx context.Context, req *pb.AdminRequest) (*pb.AdminReply, error) {
    username, ok := statickratosauth.FromContext(ctx) // the username the token belongs to
    if !ok {
        return nil, errors.Unauthorized("UNAUTHORIZED", "no username in context")
    }
    return &pb.AdminReply{Message: "hello " + username}, nil
}
```

---

<!-- TEMPLATE (EN) BEGIN: STANDARD PROJECT FOOTER -->
<!-- VERSION 2025-11-25 03:52:28.131064 +0000 UTC -->

## 📄 License

MIT License - see [LICENSE](LICENSE).

---

## 💬 Contact & Feedback

Contributions are welcome! Report bugs, suggest features, and contribute code:

- 🐛 **Mistake reports?** Open an issue on GitHub with reproduction steps
- 💡 **Fresh ideas?** Create an issue to discuss
- 📖 **Documentation confusing?** Report it so we can improve
- 🚀 **Need new features?** Share the use cases to help us understand requirements
- ⚡ **Performance issue?** Help us optimize through reporting slow operations
- 🔧 **Configuration problem?** Ask questions about complex setups
- 📢 **Follow project progress?** Watch the repo to get new releases and features
- 🌟 **Success stories?** Share how this package improved the workflow
- 💬 **Feedback?** We welcome suggestions and comments

---

## 🔧 Development

New code contributions, follow this process:

1. **Fork**: Fork the repo on GitHub (using the webpage UI).
2. **Clone**: Clone the forked project (`git clone https://github.com/yourname/repo-name.git`).
3. **Navigate**: Navigate to the cloned project (`cd repo-name`)
4. **Branch**: Create a feature branch (`git checkout -b feature/xxx`).
5. **Code**: Implement the changes, with tests on the main use cases
6. **Testing**: (Golang project) Ensure tests pass (`go test ./...`) and follow Go code style conventions
7. **Documentation**: Update documentation to support client-facing changes
8. **Stage**: Stage changes (`git add .`)
9. **Commit**: Commit changes (`git commit -m "Add feature xxx"`)
10. **Push**: Push to the branch (`git push origin feature/xxx`).
11. **PR**: Open a merge request on GitHub (on the GitHub webpage) with detailed description.

Please ensure tests pass and include relevant documentation updates.

---

## 🌟 Support

Welcome to contribute to this project via submitting merge requests and reporting issues.

**Project Support:**

- ⭐ **Give GitHub stars** if this project helps you
- 🤝 **Share with teammates** and (golang) programming friends
- 📝 **Write tech blogs** about development tools and workflows - we provide content writing support
- 🌟 **Join the ecosystem** - committed to supporting open source and the (golang) development scene

**Have Fun Coding with this package!** 🎉🎉🎉

<!-- TEMPLATE (EN) CLOSE: STANDARD PROJECT FOOTER -->
