<!-- TEMPLATE (ZH) BEGIN: BADGES -->

[![GitHub Workflow Status (branch)](https://img.shields.io/github/actions/workflow/status/yylego/kratos-static-auth/release.yml?branch=main&label=BUILD)](https://github.com/yylego/kratos-static-auth/actions/workflows/release.yml?query=branch%3Amain)
[![GoDoc](https://pkg.go.dev/badge/github.com/yylego/kratos-static-auth)](https://pkg.go.dev/github.com/yylego/kratos-static-auth)
[![Coverage Status](https://img.shields.io/coveralls/github/yylego/kratos-static-auth/main.svg)](https://coveralls.io/github/yylego/kratos-static-auth?branch=main)
[![Supported Go Versions](https://img.shields.io/badge/Go-1.26%2B-lightgrey.svg)](https://go.dev/)
[![GitHub Release](https://img.shields.io/github/release/yylego/kratos-static-auth.svg)](https://github.com/yylego/kratos-static-auth/releases)
[![Go Report Card](https://goreportcard.com/badge/github.com/yylego/kratos-static-auth)](https://goreportcard.com/report/github.com/yylego/kratos-static-auth)

<!-- TEMPLATE (ZH) CLOSE: BADGES -->

# kratos-static-auth

静态令牌认证中间件，支持预配置的用户名-令牌映射。

---

<!-- TEMPLATE (ZH) BEGIN: LANGUAGE NAVIGATION -->

## 英文文档

[ENGLISH README](README.md)

<!-- TEMPLATE (ZH) CLOSE: LANGUAGE NAVIGATION -->

## 核心特性

- 🗺️ **令牌映射**: 基于预配置的用户名-令牌映射表进行认证
- 🔑 **多种格式**: 支持简单令牌、Bearer 令牌和 Base64 Basic Auth
- 👤 **用户名注入上下文**: 认证成功后自动将用户名注入请求上下文
- 🪵 **调试日志**: 每个请求的认证结果以 debug 级别写一条日志，显示与否由日志级别决定
- ⚙️ **路由范围**: 基于路由范围配置的选择性认证

## 安装

```bash
go get github.com/yylego/kratos-static-auth
```

## 使用方法

```go
import (
    "log/slog"

    "github.com/go-kratos/kratos/v3/transport/http"
    "github.com/yylego/kratos-auth/authkratos"
    "github.com/yylego/kratos-static-auth/statickratosauth"

    pb "demo-project/api/v1" // 由 proto 生成的代码
)

func newHTTPServer(logger *slog.Logger) *http.Server {
    // 除了公开的 Ping，proto 里其余的接口都要认证
    // 用 NewExclude 列出公开的：漏写一个，只是它多要一次认证，不会对外公开
    routeScope := authkratos.NewExclude(pb.OperationDemoPing)
    // 用户名 -> 令牌，实际项目从配置文件读取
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

三种格式不用全开，客户端用哪种就启用哪种。`Bearer`、`Basic` 不区分大小写，后面的令牌要一字不差。

### 防护边界

- **手动挂的路由不在防护内。** 用 `srv.HandleFunc`、`srv.HandlePrefix` 直接挂的路由（静态文件、下载、指标）不经过 Kratos 中间件，不带令牌也能访问，要用 `http.Filter` 另外拦截。
- **gRPC 的流式接口要多挂一次。** `grpc.Middleware` 只管普通接口，不管流式接口，要把同一个中间件再传给 `grpc.StreamMiddleware`。这时每条消息都会校验令牌，但 `stream.Context()` 里用 `FromContext` 取不到用户名。HTTP 的流式接口不用另外设置。
- **gRPC 健康检查也在排除名单的管辖内。** Kratos 给每个 gRPC 服务都自动注册健康检查。探针不带令牌时，把 `grpc_health_v1.Health_Check_FullMethodName` 加进 `NewExclude`。
- **不限制试错次数。** 对公网开放时，要另配限流或访问控制，否则密码会被反复猜测。
- **令牌明文传输。** Basic Auth 只是编码，没有加密，要走 HTTPS。
- **写进网页前端的令牌等于公开。** 它只能挡掉随手的调用，不能代替用户登录。

### 更换请求头

默认从 `Authorization` 读取令牌。同一个服务里还有另一层登录校验时，用 `WithFieldName` 换一个请求头，两层就不会抢同一个：

```go
cfg := statickratosauth.NewConfig(routeScope, tokens).
    WithFieldName("X-Client-Token"). // X-Client-Token: secret-token-123
    WithSimpleEnable()
```

名字里不要带下划线，Nginx 默认会丢弃这样的请求头。浏览器跨域调用时，新的请求头还要加进 CORS 的允许列表。

### 启动检查

配置写错时 `NewMiddleware` 在启动时就 panic，不会等到每个请求都返回 401 才发现：

- 没有启用任何令牌类型：至少调用 `WithSimpleEnable`、`WithBearerEnable`、`WithBase64Enable` 中的一个。
- 一个用户都没有配置：多半是配置文件漏写了这一段，或者键名写错。
- 有用户的令牌为空：否则 `Basic base64(admin:)` 就能通过，等于不用密码就能登录。
- 有用户名为空：否则业务代码取到的用户名是空的，看着却像认证过。
- 启用 `WithSimpleEnable` 或 `WithBearerEnable` 时，令牌首尾带空白或换行：HTTP 会去掉请求头首尾的空白，永远对不上。多半是从密钥文件读取时带着末尾的换行。
- 两个用户在已启用的格式下算出相同的认证内容：它只能对应其中一个。例如启用 `WithSimpleEnable` 或 `WithBearerEnable` 时共用一个令牌、简单令牌正好等于 `Bearer ` 加别人的令牌、`alice:team` + `secret` 与 `alice` + `team:secret` 这样编码后相同的 Basic Auth 组合。只启用 `WithBase64Enable` 时，两个用户密码相同没有问题。panic 信息写出这两个用户名，不带令牌本身。

### 自定义错误

没带令牌、令牌对不上时，默认都返回 `401 UNAUTHORIZED`。想返回自己的错误码，用 `WithMissingErk(newErk)` 和 `WithInvalidErk(newErk)` 分别传一个 `func(ctx context.Context) *errors.Error`；想记日志就写在这个函数里。函数返回 `nil` 时请求照样被拒绝，返回默认的 401，并记一条 Warn 日志。

### 在业务代码中获取用户名

```go
func (s *DemoService) Admin(ctx context.Context, req *pb.AdminRequest) (*pb.AdminReply, error) {
    username, ok := statickratosauth.FromContext(ctx) // 令牌所属的用户
    if !ok {
        return nil, errors.Unauthorized("UNAUTHORIZED", "no username in context")
    }
    return &pb.AdminReply{Message: "hello " + username}, nil
}
```

---

<!-- TEMPLATE (ZH) BEGIN: STANDARD PROJECT FOOTER -->
<!-- VERSION 2025-11-25 03:52:28.131064 +0000 UTC -->

## 📄 许可证类型

MIT 许可证 - 详见 [LICENSE](LICENSE)。

---

## 💬 联系与反馈

非常欢迎贡献代码！报告 BUG、建议功能、贡献代码：

- 🐛 **问题报告？** 在 GitHub 上提交问题并附上重现步骤
- 💡 **新颖思路？** 创建 issue 讨论
- 📖 **文档疑惑？** 报告问题，帮助我们完善文档
- 🚀 **需要功能？** 分享使用场景，帮助理解需求
- ⚡ **性能瓶颈？** 报告慢操作，协助解决性能问题
- 🔧 **配置困扰？** 询问复杂设置的相关问题
- 📢 **关注进展？** 关注仓库以获取新版本和功能
- 🌟 **成功案例？** 分享这个包如何改善工作流程
- 💬 **反馈意见？** 欢迎提出建议和意见

---

## 🔧 代码贡献

新代码贡献，请遵循此流程：

1. **Fork**：在 GitHub 上 Fork 仓库（使用网页界面）
2. **克隆**：克隆 Fork 的项目（`git clone https://github.com/yourname/repo-name.git`）
3. **导航**：进入克隆的项目（`cd repo-name`）
4. **分支**：创建功能分支（`git checkout -b feature/xxx`）
5. **编码**：实现您的更改，并给主要用法写测试
6. **测试**：（Golang 项目）确保测试通过（`go test ./...`）并遵循 Go 代码风格约定
7. **文档**：面向用户的更改需要更新文档
8. **暂存**：暂存更改（`git add .`）
9. **提交**：提交更改（`git commit -m "Add feature xxx"`）
10. **推送**：推送到分支（`git push origin feature/xxx`）
11. **PR**：在 GitHub 上打开 Merge Request（在 GitHub 网页上）并提供详细描述

请确保测试通过并包含相关的文档更新。

---

## 🌟 项目支持

非常欢迎通过提交 Merge Request 和报告问题来贡献此项目。

**项目支持：**

- ⭐ **给予星标**如果项目对您有帮助
- 🤝 **分享项目**给团队成员和（golang）编程朋友
- 📝 **撰写博客**关于开发工具和工作流程 - 我们提供写作支持
- 🌟 **加入生态** - 致力于支持开源和（golang）开发场景

**祝你用这个包编程愉快！** 🎉🎉🎉

<!-- TEMPLATE (ZH) CLOSE: STANDARD PROJECT FOOTER -->
