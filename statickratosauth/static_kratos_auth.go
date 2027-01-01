// Package statickratosauth: Static token authentication middleware
// Provides out-of-box auth with username-token map and various token format support
// Supports simple tokens, Bearer tokens, and Base64-encoded Basic Auth
// Auto-injects authenticated username into request context
//
// statickratosauth: 静态令牌认证中间件
// 提供开箱即用的认证功能，支持用户名-令牌映射和多种令牌格式
// 支持简单令牌、Bearer 令牌和 Base64 编码的 Basic Auth
// 自动将已认证的用户名注入请求上下文
package statickratosauth

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/go-kratos/kratos/v3/errors"
	"github.com/go-kratos/kratos/v3/middleware"
	"github.com/go-kratos/kratos/v3/middleware/selector"
	"github.com/go-kratos/kratos/v3/transport"
	"github.com/yylego/kratos-auth/authkratos"
	"github.com/yylego/kratos-static-auth/internal/utils"
)

// NewErkFunc builds the error the middleware responds with
// The configured function builds auth errors and can log the rejection
//
// NewErkFunc 构造中间件要返回的错误
// 缺少令牌或令牌无效时调用对应的配置函数，也可在函数中记录拒绝原因
type NewErkFunc func(ctx context.Context) *errors.Error

// Config holds authentication middleware configuration
// Includes route scope, token map, and enabled token types
//
// Config 认证中间件配置
// 包含路由范围、令牌映射和启用的令牌类型
type Config struct {
	routeScope   *authkratos.RouteScope // Route scope config // 路由范围配置
	authTokens   map[string]string      // Username to token map // 用户名到令牌的映射
	fieldName    string                 // Request field name // 请求头字段名
	simpleEnable bool                   // Enable simple token type // 启用简单令牌类型
	bearerEnable bool                   // Enable Bearer token type // 启用 Bearer 令牌类型
	base64Enable bool                   // Enable Base64 Basic Auth type // 启用 Base64 Basic Auth 类型
	missingErk   NewErkFunc             // Builds the response when the token is missing, unset means the default 401 UNAUTHORIZED // 没带令牌时构造返回的错误，不设置就用默认的 401 UNAUTHORIZED
	invalidErk   NewErkFunc             // Builds the response when the token matches nothing, unset means the default 401 UNAUTHORIZED // 令牌对不上时构造返回的错误，不设置就用默认的 401 UNAUTHORIZED
}

// NewConfig creates a new Config with route scope and token map
// Default: field name "Authorization", no token type enabled yet
//
// NewConfig 创建新的配置，包含路由范围和令牌映射
// 默认字段名 "Authorization"，还没有启用任何令牌类型
func NewConfig(
	routeScope *authkratos.RouteScope,
	authTokens map[string]string,
) *Config {
	return &Config{
		routeScope: routeScope,
		authTokens: authTokens,
		fieldName:  "Authorization",
	}
}

// WithFieldName sets request field name used in authentication
// Avoid non-standard names in configuration
// Nginx ignores names with underscores unless underscores_in_headers is on
// Recommend not using names with extra punctuation in development
//
// WithFieldName 设置请求头中用于认证的字段名
// 注意配置时不要配置非标准的字段名
// Nginx 默认忽略带有下划线的 headers 信息，除非配置 underscores_in_headers on
// 因此在开发中建议不要配置含特殊字符的字段名
func (c *Config) WithFieldName(fieldName string) *Config {
	c.fieldName = fieldName
	return c
}

// FieldName returns the request field name used in authentication
//
// FieldName 返回请求头中用于认证的字段名
func (c *Config) FieldName() string {
	return c.fieldName
}

// WithSimpleEnable enables simple token type authentication
// Token format: "secret-token-123"
//
// WithSimpleEnable 启用简单令牌类型认证
// 令牌格式: "secret-token-123"
func (c *Config) WithSimpleEnable() *Config {
	c.simpleEnable = true
	return c
}

// WithBearerEnable enables Bearer token type authentication
// Token format: "Bearer secret-token-123", where "Bearer" is case-insensitive
//
// WithBearerEnable 启用 Bearer 令牌类型认证
// 令牌格式: "Bearer secret-token-123"，其中 "Bearer" 不区分大小写
func (c *Config) WithBearerEnable() *Config {
	c.bearerEnable = true
	return c
}

// WithBase64Enable enables Base64 Basic Auth type authentication
// Token format: "Basic base64(username:password)", where "Basic" is case-insensitive
//
// WithBase64Enable 启用 Base64 Basic Auth 类型认证
// 令牌格式: "Basic base64(username:password)"，其中 "Basic" 不区分大小写
func (c *Config) WithBase64Enable() *Config {
	c.base64Enable = true
	return c
}

// WithMissingErk sets the function that builds the response when a request inside the scope brings no token
// Without it the middleware responds 401 UNAUTHORIZED
// When the function returns `nil`, the request stays rejected with the default 401, and a warning is logged
//
// WithMissingErk 设置范围内的请求没带令牌时用来构造错误的函数
// 不设置时中间件返回 401 UNAUTHORIZED
// 函数返回 nil 时请求照样被拒绝，返回默认的 401，并记一条 Warn 日志
func (c *Config) WithMissingErk(newErk NewErkFunc) *Config {
	c.missingErk = newErk
	return c
}

// WithInvalidErk sets the function that builds the response when the token matches none of the configured tokens
// Without it the middleware responds 401 UNAUTHORIZED
// When the function returns `nil`, the request stays rejected with the default 401, and a warning is logged
//
// WithInvalidErk 设置令牌跟配置的令牌都对不上时用来构造错误的函数
// 不设置时中间件返回 401 UNAUTHORIZED
// 函数返回 nil 时请求照样被拒绝，返回默认的 401，并记一条 Warn 日志
func (c *Config) WithInvalidErk(newErk NewErkFunc) *Config {
	c.invalidErk = newErk
	return c
}

// SimpleTokens returns username to token map
// Returns nil if Config is nil
//
// SimpleTokens 返回用户名到令牌的映射
// Config 为 nil 时返回 nil
func (c *Config) SimpleTokens() map[string]string {
	if c != nil {
		return c.authTokens
	}
	return nil
}

// Base64Tokens returns username to Basic Auth token map
//
// Base64Tokens 返回用户名到 Basic Auth 令牌的映射
func (c *Config) Base64Tokens() map[string]string {
	var res = make(map[string]string, len(c.SimpleTokens()))
	for username, password := range c.SimpleTokens() {
		res[username] = utils.BasicAuth(username, password)
	}
	return res
}

// LookupBase64Token looks up the username and encodes its Basic Auth token
// Panics when the username is absent; a blank token also causes a panic
//
// LookupBase64Token 根据用户名挑选 Basic Auth 令牌
// 用户名不存在或令牌为空时 panic
func (c *Config) LookupBase64Token(username string) string {
	password, ok := c.SimpleTokens()[username]
	if !ok {
		panic(fmt.Errorf("static-kratos-auth: username %q is not configured", username))
	}
	if password == "" {
		panic(fmt.Errorf("static-kratos-auth: username %q has a blank token", username))
	}
	return utils.BasicAuth(username, password)
}

// RandomBase64Token returns the Basic Auth token of a random username, to use in tests and scripts that accept each username
// Panics when no usernames are configured
//
// RandomBase64Token 随机返回一个用户的 Basic Auth 令牌，用在测试和脚本里，适合不挑用户名的场合
// 一个用户都没有配置时 panic
func (c *Config) RandomBase64Token() string {
	return c.LookupBase64Token(utils.Sample(slices.Collect(maps.Keys(c.SimpleTokens()))))
}

// NewMiddleware creates the auth middleware: routes inside the scope need a token that matches one of the configured tokens in an enabled format
// A missing token and a token that matches nothing get 401 UNAUTHORIZED (change them with WithMissingErk and WithInvalidErk), routes outside the scope pass through
// On success the username goes into the context, to read with FromContext
// Two kinds of routes do not go through it: HTTP routes attached with HandleFunc / HandlePrefix, and gRPC streams unless it is also passed to grpc.StreamMiddleware
// Panics on a wrong config: no token type enabled, no usernames, a blank username, a blank token, a token with spaces at its ends in the simple / "Bearer" types, two usernames that share one auth token
// Each request writes one debug message, and the startup writes one info message
//
// NewMiddleware 创建认证中间件：范围内的路由要带令牌，并且按已启用的格式跟配置的某个令牌对上
// 没带令牌、令牌对不上都返回 401 UNAUTHORIZED（用 WithMissingErk、WithInvalidErk 换成别的错误），范围外的路由直接放行
// 认证成功后用户名放进 context，用 FromContext 取出
// 有两种路由不经过它：HTTP 服务上用 HandleFunc、HandlePrefix 直接挂的；gRPC 的流式接口，要用 grpc.StreamMiddleware 再挂一次
// 配置写错时 panic：没有启用任何令牌类型、一个用户都没有、用户名为空、令牌为空、简单令牌或 Bearer 令牌首尾带空白、两个用户的认证内容相同
// 每个请求写一条 debug 日志，启动时写一条 info 日志
func NewMiddleware(cfg *Config, applog *slog.Logger) middleware.Middleware {
	accounts := newAccounts(cfg)

	applog.Info(
		"static-kratos-auth: new middleware",
		"field-name",
		cfg.fieldName,
		"auth-tokens",
		len(cfg.authTokens),
		"side",
		cfg.routeScope.Side,
		"operations",
		slices.Sorted(maps.Keys(cfg.routeScope.OperationSet)),
		"simple-enable",
		cfg.simpleEnable,
		"bearer-enable",
		cfg.bearerEnable,
		"base64-enable",
		cfg.base64Enable,
	)
	return selector.Server(middlewareFunc(cfg, accounts, applog)).Match(matchFunc(cfg, applog)).Build()
}

// account tells which username an auth content belongs to, and the token type it uses
// account 表示一段认证内容对应的用户名，以及用的是哪种令牌类型
type account struct {
	username  string
	tokenType string
}

// newAccounts checks the config and maps each accepted auth content (what the request field holds) to its account
// A wrong config shows up at startup, not as 401 on each request
//
// newAccounts 检查配置，并把每段能通过的认证内容（请求头里的整个值）对应到用户名
// 配置写错在启动时就暴露，而不是每个请求都返回 401
func newAccounts(cfg *Config) map[string]*account {
	if !cfg.simpleEnable && !cfg.bearerEnable && !cfg.base64Enable {
		panic(fmt.Errorf("static-kratos-auth: no token type enabled, enable one with WithSimpleEnable, WithBearerEnable, WithBase64Enable"))
	}
	// The common cause: the section is missing in the config file, its name is misspelled
	// 多半是配置文件漏写了这一段，或者键名写错
	if len(cfg.authTokens) == 0 {
		panic(fmt.Errorf("static-kratos-auth: no usernames configured, the token map is blank"))
	}

	accounts := make(map[string]*account, len(cfg.authTokens))
	// The auth content a request sends picks the username, so each one must belong to one username. Two usernames clash in these cases:
	// - the same token with the simple type / the "Bearer" type enabled
	// - a simple token that equals "Bearer " plus the token of the second username
	// - Basic Auth pairs such as "alice:team"+"secret" and "alice"+"team:secret", which encode to the same string
	// Basic Auth carries the username, so the same password on two usernames is fine when it is the one type enabled
	//
	// 用户名由请求带的认证内容决定，所以每一段只能对应一个用户名。这几种情况两个用户会撞在一起：
	// 简单令牌或 Bearer 令牌相同、简单令牌正好等于 "Bearer " 加别人的令牌、
	// 或者 "alice:team"+"secret" 和 "alice"+"team:secret" 这样编码后相同的 Basic Auth 组合
	// Basic Auth 自带用户名，只启用它时两个用户密码相同没有问题
	set := func(content string, username string, tokenType string) {
		content = unifyScheme(content)
		if previous, ok := accounts[content]; ok && previous.username != username {
			panic(fmt.Errorf("static-kratos-auth: usernames %q and %q share one auth token", min(previous.username, username), max(previous.username, username)))
		}
		accounts[content] = &account{
			username:  username,
			tokenType: tokenType,
		}
	}

	for username, token := range cfg.authTokens {
		// FromContext would return "" and true, as if there were a username
		// 否则 FromContext 会返回空串和 true，看着像认证过的
		if username == "" {
			panic(fmt.Errorf("static-kratos-auth: a blank username is configured"))
		}
		// A blank token lets "Basic base64(username:)" pass, which is a login with no password
		// 空令牌会让 "Basic base64(用户名:)" 通过，等于不用密码就能登录
		if token == "" {
			panic(fmt.Errorf("static-kratos-auth: username %q has a blank token", username))
		}
		// HTTP drops the spaces at both ends of a request field, so this token matches no request
		// The common cause is the newline at the end of a secret file
		//
		// HTTP 会去掉请求头首尾的空白，这样的令牌永远对不上
		// 多半是从密钥文件读出来时带着末尾的换行
		if (cfg.simpleEnable || cfg.bearerEnable) && strings.TrimSpace(token) != token {
			panic(fmt.Errorf("static-kratos-auth: the token of username %q has spaces / newlines at its ends", username))
		}

		if cfg.simpleEnable {
			set(token, username, "simple")
		}
		if cfg.bearerEnable {
			set("Bearer "+token, username, "bearer")
		}
		if cfg.base64Enable {
			set(utils.BasicAuth(username, token), username, "base64")
		}
	}
	return accounts
}

// unifyScheme writes the scheme at the start of an auth content as "Bearer" / "Basic", since RFC 9110 defines it as case-insensitive
// The token itself stays as is, and matches in exact case
//
// unifyScheme 把认证内容开头的方案名统一写成 "Bearer" / "Basic"，因为 RFC 9110 规定方案名不区分大小写
// 令牌本身原样保留，要一字不差才能对上
func unifyScheme(content string) string {
	name, token, ok := strings.Cut(content, " ")
	if !ok {
		return content
	}
	for _, scheme := range []string{"Bearer", "Basic"} {
		if strings.EqualFold(name, scheme) {
			return scheme + " " + strings.TrimSpace(token)
		}
	}
	return content
}

// matchFunc creates route matching function
// Returns true if operation should be authenticated
//
// matchFunc 创建路由匹配函数
// 操作需要认证时返回 true
func matchFunc(cfg *Config, applog *slog.Logger) selector.MatchFunc {
	return func(ctx context.Context, operation string) bool {
		match := cfg.routeScope.Match(operation)
		if !match {
			applog.Debug("static-kratos-auth: request passed without a check, operation outside the scope", "operation", operation)
		}
		return match
	}
}

// middlewareFunc creates authentication middleware implementation
// Validates tokens and injects username into context
//
// middlewareFunc 创建实际的认证中间件
// 验证令牌并在 context 中注入用户名
func middlewareFunc(cfg *Config, accounts map[string]*account, applog *slog.Logger) middleware.Middleware {
	return func(handleFunc middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			tsp, ok := transport.FromServerContext(ctx)
			if !ok {
				return nil, errors.Unauthorized("UNAUTHORIZED", "static-kratos-auth: no server transport in the context")
			}
			authToken := tsp.RequestHeader().Get(cfg.fieldName)
			if authToken == "" {
				applog.Debug("static-kratos-auth: request rejected, auth-token is missing", "operation", tsp.Operation(), "field-name", cfg.fieldName)
				if cfg.missingErk != nil {
					if erk := cfg.missingErk(ctx); erk != nil {
						return nil, erk
					}
					applog.Warn("static-kratos-auth: the WithMissingErk function returned nil, the default response is used")
				}
				return nil, errors.Unauthorized("UNAUTHORIZED", fmt.Sprintf("static-kratos-auth: auth-token is missing in header %q", cfg.fieldName))
			}
			matched, ok := accounts[unifyScheme(authToken)]
			if !ok {
				applog.Debug("static-kratos-auth: request rejected, auth-token mismatch", "operation", tsp.Operation())
				if cfg.invalidErk != nil {
					if erk := cfg.invalidErk(ctx); erk != nil {
						return nil, erk
					}
					applog.Warn("static-kratos-auth: the WithInvalidErk function returned nil, the default response is used")
				}
				return nil, errors.Unauthorized("UNAUTHORIZED", "static-kratos-auth: auth-token mismatch")
			}
			applog.Debug(
				"static-kratos-auth: request passed",
				"operation",
				tsp.Operation(),
				"username",
				matched.username,
				"token-type",
				matched.tokenType,
			)
			return handleFunc(NewContext(ctx, matched.username), req)
		}
	}
}

// usernameKey is the context lookup type used to store the username
//
// usernameKey 是存储和读取上下文用户名时使用的键类型
type usernameKey struct{}

// NewContext puts the username into the context
// The middleware calls it on auth success, so business code can read the username with FromContext
//
// NewContext 把用户名放进 context
// 认证成功时中间件会调用它，业务代码再用 FromContext 取出用户名
func NewContext(ctx context.Context, username string) context.Context {
	return context.WithValue(ctx, usernameKey{}, username)
}

// FromContext reads the username from the context, with a flag that tells if it is there
//
// FromContext 从 context 取出用户名，并返回是否取到
func FromContext(ctx context.Context) (string, bool) {
	username, ok := ctx.Value(usernameKey{}).(string)
	return username, ok
}
