package statickratosauth

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	nethttp "net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-kratos/kratos/v3/errors"
	"github.com/go-kratos/kratos/v3/transport/http"
	"github.com/stretchr/testify/require"
	"github.com/yylego/kratos-auth/authkratos"
)

// newTestServer serves a Kratos HTTP app with the auth middleware and two routes:
// /profile (/api.Demo/Profile) and /health (/api.Demo/Health), both echo the username in the context
//
// newTestServer 启动带认证中间件的 Kratos HTTP 服务，挂两个路由：
// /profile（/api.Demo/Profile）和 /health（/api.Demo/Health），都回显 context 里的用户名
func newTestServer(t *testing.T, cfg *Config, logger *slog.Logger) *httptest.Server {
	srv := http.NewServer(http.Middleware(NewMiddleware(cfg, logger)))
	route := srv.Route("/")
	route.GET("/profile", func(ctx http.Context) error {
		http.SetOperation(ctx, "/api.Demo/Profile")
		return respondUsername(ctx)
	})
	route.GET("/health", func(ctx http.Context) error {
		http.SetOperation(ctx, "/api.Demo/Health")
		return respondUsername(ctx)
	})
	server := httptest.NewServer(srv)
	t.Cleanup(server.Close)
	return server
}

func respondUsername(ctx http.Context) error {
	handle := ctx.Middleware(func(ctx context.Context, req any) (any, error) {
		username, _ := FromContext(ctx)
		return map[string]string{"username": username}, nil
	})
	res, err := handle(ctx, nil)
	if err != nil {
		return err
	}
	return ctx.Result(200, res)
}

// sendRequest sends a GET request with the given request field and returns the status code and response content
// sendRequest 发一个带指定请求头的 GET 请求，返回状态码和响应体
func sendRequest(t *testing.T, address string, fieldName string, token string) (int, string) {
	request, err := nethttp.NewRequest(nethttp.MethodGet, address, nil)
	require.NoError(t, err)
	if token != "" {
		request.Header.Set(fieldName, token)
	}
	response, err := nethttp.DefaultClient.Do(request)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, response.Body.Close())
	}()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return response.StatusCode, string(body)
}

func TestNewMiddleware(t *testing.T) {
	tokens := map[string]string{"admin": "secret-token-123", "guest": "guest-token-456"}
	cfg := NewConfig(authkratos.NewExclude("/api.Demo/Health"), tokens).
		WithSimpleEnable().
		WithBearerEnable().
		WithBase64Enable()
	server := newTestServer(t, cfg, slog.Default())

	t.Run("case-1", func(t *testing.T) {
		// Each enabled format picks the username the token belongs to
		// 每种已启用的格式都能认出令牌对应的用户名
		code, body := sendRequest(t, server.URL+"/profile", "Authorization", "secret-token-123")
		require.Equal(t, 200, code)
		require.Equal(t, `{"username":"admin"}`, body)

		code, body = sendRequest(t, server.URL+"/profile", "Authorization", "Bearer guest-token-456")
		require.Equal(t, 200, code)
		require.Equal(t, `{"username":"guest"}`, body)

		code, body = sendRequest(t, server.URL+"/profile", "Authorization", cfg.LookupBase64Token("guest"))
		require.Equal(t, 200, code)
		require.Equal(t, `{"username":"guest"}`, body)
	})

	t.Run("case-2", func(t *testing.T) {
		// Outside the scope no token is needed
		// 范围外的路由不用带令牌
		code, body := sendRequest(t, server.URL+"/health", "Authorization", "")
		require.Equal(t, 200, code)
		require.Equal(t, `{"username":""}`, body)
	})

	t.Run("case-3", func(t *testing.T) {
		code, body := sendRequest(t, server.URL+"/profile", "Authorization", "")
		require.Equal(t, 401, code)
		require.Equal(t, `{"code":401,"reason":"UNAUTHORIZED","message":"static-kratos-auth: auth-token is missing in header \"Authorization\""}`, body)
	})

	t.Run("case-4", func(t *testing.T) {
		// The case of "Bearer" makes no difference, the case of the token does
		// "Bearer" 不区分大小写，令牌要一字不差
		code, body := sendRequest(t, server.URL+"/profile", "Authorization", "Bearer SECRET-TOKEN-123")
		require.Equal(t, 401, code)
		require.Equal(t, `{"code":401,"reason":"UNAUTHORIZED","message":"static-kratos-auth: auth-token mismatch"}`, body)
	})
}

func TestNewConfig(t *testing.T) {
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"})
	require.Equal(t, "Authorization", cfg.FieldName())
}

func TestConfig_WithFieldName(t *testing.T) {
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"}).
		WithFieldName("X-Token").
		WithSimpleEnable()
	require.Equal(t, "X-Token", cfg.FieldName())
	server := newTestServer(t, cfg, slog.Default())

	code, body := sendRequest(t, server.URL+"/profile", "X-Token", "secret-token-123")
	require.Equal(t, 200, code)
	require.Equal(t, `{"username":"admin"}`, body)
}

func TestConfig_WithSimpleEnable(t *testing.T) {
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"}).WithSimpleEnable()
	server := newTestServer(t, cfg, slog.Default())

	code, body := sendRequest(t, server.URL+"/profile", "Authorization", "secret-token-123")
	require.Equal(t, 200, code)
	require.Equal(t, `{"username":"admin"}`, body)

	// A format that is not enabled does not pass
	// 没有启用的格式不能通过
	code, _ = sendRequest(t, server.URL+"/profile", "Authorization", "Bearer secret-token-123")
	require.Equal(t, 401, code)
}

func TestConfig_WithBearerEnable(t *testing.T) {
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"}).WithBearerEnable()
	server := newTestServer(t, cfg, slog.Default())

	code, body := sendRequest(t, server.URL+"/profile", "Authorization", "Bearer secret-token-123")
	require.Equal(t, 200, code)
	require.Equal(t, `{"username":"admin"}`, body)

	code, body = sendRequest(t, server.URL+"/profile", "Authorization", "bearer secret-token-123")
	require.Equal(t, 200, code)
	require.Equal(t, `{"username":"admin"}`, body)
}

func TestConfig_WithBase64Enable(t *testing.T) {
	// Basic Auth carries the username, so two usernames can have the same password
	// Basic Auth 自带用户名，所以两个用户的密码相同也分得清
	tokens := map[string]string{"admin": "same-token-789", "guest": "same-token-789"}
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), tokens).WithBase64Enable()
	server := newTestServer(t, cfg, slog.Default())

	code, body := sendRequest(t, server.URL+"/profile", "Authorization", cfg.LookupBase64Token("admin"))
	require.Equal(t, 200, code)
	require.Equal(t, `{"username":"admin"}`, body)

	code, body = sendRequest(t, server.URL+"/profile", "Authorization", cfg.LookupBase64Token("guest"))
	require.Equal(t, 200, code)
	require.Equal(t, `{"username":"guest"}`, body)

	code, body = sendRequest(t, server.URL+"/profile", "Authorization", "basic YWRtaW46c2FtZS10b2tlbi03ODk=")
	require.Equal(t, 200, code)
	require.Equal(t, `{"username":"admin"}`, body)
}

func TestConfig_WithMissingErk(t *testing.T) {
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"}).
		WithSimpleEnable().
		WithMissingErk(func(ctx context.Context) *errors.Error {
			return errors.Unauthorized("TOKEN_MISSING", "please sign in")
		})
	server := newTestServer(t, cfg, slog.Default())

	code, body := sendRequest(t, server.URL+"/profile", "Authorization", "")
	require.Equal(t, 401, code)
	require.Equal(t, `{"code":401,"reason":"TOKEN_MISSING","message":"please sign in"}`, body)
}

func TestConfig_WithInvalidErk(t *testing.T) {
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"}).
		WithSimpleEnable().
		WithInvalidErk(func(ctx context.Context) *errors.Error {
			return errors.Unauthorized("TOKEN_INVALID", "token invalid")
		})
	server := newTestServer(t, cfg, slog.Default())

	code, body := sendRequest(t, server.URL+"/profile", "Authorization", "not-a-token")
	require.Equal(t, 401, code)
	require.Equal(t, `{"code":401,"reason":"TOKEN_INVALID","message":"token invalid"}`, body)
}

// TestNewMiddleware_SharedToken checks that two usernames with the same auth content stop the startup
// Without the check, the request of one would count as the request of both. The message names the two and leaves the token out
//
// TestNewMiddleware_SharedToken 检查两个用户的认证内容相同时启动就 panic
// 否则一个用户会被认成另一个。panic 信息写出两个用户名，不带令牌本身
func TestNewMiddleware_SharedToken(t *testing.T) {
	routeScope := authkratos.NewInclude("/api.Demo/Profile")

	t.Run("case-1", func(t *testing.T) {
		// Two usernames have the same token
		// 两个用户配了同一个令牌
		cfg := NewConfig(routeScope, map[string]string{"admin": "same-token-789", "guest": "same-token-789"}).WithBearerEnable()
		require.PanicsWithError(t, `static-kratos-auth: usernames "admin" and "guest" share one auth token`, func() {
			NewMiddleware(cfg, slog.Default())
		})
	})

	t.Run("case-2", func(t *testing.T) {
		// A simple token equals "Bearer " plus the token of the second username, in lowercase
		// 简单令牌等于 "Bearer " 加另一个用户的令牌，只是大小写不同
		cfg := NewConfig(routeScope, map[string]string{"admin": "bearer guest-token", "guest": "guest-token"}).WithSimpleEnable().WithBearerEnable()
		require.PanicsWithError(t, `static-kratos-auth: usernames "admin" and "guest" share one auth token`, func() {
			NewMiddleware(cfg, slog.Default())
		})
	})

	t.Run("case-3", func(t *testing.T) {
		// Basic Auth joins username and token with a colon, so these two pairs encode to the same string
		// Basic Auth 用冒号连接用户名和令牌，这两组编码后是同一个字符串
		cfg := NewConfig(routeScope, map[string]string{"alice:team": "secret", "alice": "team:secret"}).WithBase64Enable()
		require.PanicsWithError(t, `static-kratos-auth: usernames "alice" and "alice:team" share one auth token`, func() {
			NewMiddleware(cfg, slog.Default())
		})
	})
}

func TestConfig_SimpleTokens(t *testing.T) {
	tokens := map[string]string{"admin": "secret-token-123"}
	require.Equal(t, tokens, NewConfig(authkratos.NewInclude("/api.Demo/Profile"), tokens).SimpleTokens())
}

func TestConfig_Base64Tokens(t *testing.T) {
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"})
	require.Equal(t, map[string]string{"admin": "Basic YWRtaW46c2VjcmV0LXRva2VuLTEyMw=="}, cfg.Base64Tokens())
}

func TestConfig_LookupBase64Token(t *testing.T) {
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"})
	require.Equal(t, "Basic YWRtaW46c2VjcmV0LXRva2VuLTEyMw==", cfg.LookupBase64Token("admin"))
}

func TestConfig_RandomBase64Token(t *testing.T) {
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"})
	require.Equal(t, "Basic YWRtaW46c2VjcmV0LXRva2VuLTEyMw==", cfg.RandomBase64Token())
}

func TestNewContext(t *testing.T) {
	username, ok := FromContext(NewContext(context.Background(), "admin"))
	require.True(t, ok)
	require.Equal(t, "admin", username)
}

func TestFromContext(t *testing.T) {
	username, ok := FromContext(context.Background())
	require.False(t, ok)
	require.Equal(t, "", username)
}

// TestNewMiddleware_Logs shows the logs at debug level: one at startup, then one on each request
// TestNewMiddleware_Logs 展示 debug 级别下的日志：启动时一条，每个请求再各写一条
func TestNewMiddleware_Logs(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if attr.Key == slog.TimeKey {
				return slog.Attr{} // Drop the time so the output stays the same on each run // 去掉时间，每次输出才一样
			}
			return attr
		},
	}))
	cfg := NewConfig(authkratos.NewInclude("/api.Demo/Profile"), map[string]string{"admin": "secret-token-123"}).WithSimpleEnable()
	server := newTestServer(t, cfg, logger)

	code, _ := sendRequest(t, server.URL+"/profile", "Authorization", "secret-token-123")
	require.Equal(t, 200, code)
	code, _ = sendRequest(t, server.URL+"/health", "Authorization", "")
	require.Equal(t, 200, code)
	code, _ = sendRequest(t, server.URL+"/profile", "Authorization", "")
	require.Equal(t, 401, code)
	code, _ = sendRequest(t, server.URL+"/profile", "Authorization", "not-a-token")
	require.Equal(t, 401, code)
	server.Close()

	require.Equal(t, `level=INFO msg="static-kratos-auth: new middleware" field-name=Authorization auth-tokens=1 side=INCLUDE operations=[/api.Demo/Profile] simple-enable=true bearer-enable=false base64-enable=false
level=DEBUG msg="static-kratos-auth: request passed" operation=/api.Demo/Profile username=admin token-type=simple
level=DEBUG msg="static-kratos-auth: request passed without a check, operation outside the scope" operation=/api.Demo/Health
level=DEBUG msg="static-kratos-auth: request rejected, auth-token is missing" operation=/api.Demo/Profile field-name=Authorization
level=DEBUG msg="static-kratos-auth: request rejected, auth-token mismatch" operation=/api.Demo/Profile
`, output.String())
}
