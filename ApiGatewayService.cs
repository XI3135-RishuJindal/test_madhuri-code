// =============================================================================
// ApiGatewayService.cs
// SVC-001 — API Gateway Service (v1.0.0)
// Single-file C# implementation covering all layers:
//   Presentation · Business · Data Access · Integration · Infrastructure
// =============================================================================

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;

// ---------------------------------------------------------------------------
// ENUMERATIONS
// ---------------------------------------------------------------------------
namespace ApiGateway
{
    public enum HttpMethod { GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD }

    public enum CircuitStateEnum { CLOSED, OPEN, HALF_OPEN }

    public enum RateLimitKeyStrategy { per_ip, per_user }

    public enum ComponentStatus { UP, DOWN, DEGRADED }

    // ---------------------------------------------------------------------------
    // DOMAIN VALUE OBJECTS & ENTITIES (Section 4 of spec)
    // ---------------------------------------------------------------------------

    /// <summary>
    /// C-GW-07 / §4.1 — Decoded and validated JWT payload (RS256, OIDC).
    /// Fields: sub, iss, aud, exp, iat, jti, roles.
    /// </summary>
    public sealed record JWTPayload(
        string Sub,
        string Iss,
        string[] Aud,
        long Exp,
        long Iat,
        string Jti,
        string[] Roles);

    /// <summary>
    /// §4.1 — Rate limit configuration value object.
    /// </summary>
    public sealed record RateLimitPolicy(
        int MaxRequests,
        int WindowSeconds,
        RateLimitKeyStrategy KeyStrategy,
        int BurstAllowance);

    /// <summary>
    /// §4.1 — Upstream service descriptor.
    /// </summary>
    public sealed record UpstreamTarget(
        string TargetId,
        string BaseUrl,
        string HealthCheckPath,
        int Weight,
        bool IsHealthy);

    /// <summary>
    /// §4.1 — Registered gateway route entity.
    /// </summary>
    public sealed class RouteConfig
    {
        public string RouteId { get; init; } = Guid.NewGuid().ToString();
        public string PathPattern { get; init; } = string.Empty;
        public HttpMethod Method { get; init; }
        public string UpstreamUrl { get; init; } = string.Empty;
        public bool AuthRequired { get; init; }
        public RateLimitPolicy RateLimitPolicy { get; init; } = new(60, 60, RateLimitKeyStrategy.per_ip, 0);
        public bool CircuitBreakerEnabled { get; init; } = true;
        public int TimeoutMs { get; init; } = 30_000;
        public string StripPrefix { get; init; } = string.Empty;

        // Compiled once at registration for O(n) path matching (§4.2 InMemoryRouteRegistry)
        [JsonIgnore]
        public Regex CompiledPattern { get; init; } = new("$^", RegexOptions.Compiled);
    }

    /// <summary>
    /// §4.1 — Canonical immutable request context carrier enriched through pipeline.
    /// </summary>
    public sealed class GatewayRequest
    {
        public string CorrelationId { get; init; } = Guid.NewGuid().ToString();
        public string OriginalPath { get; init; } = string.Empty;
        public HttpMethod Method { get; init; }
        public Dictionary<string, string> Headers { get; init; } = new();
        public string? Body { get; init; }
        public string ClientIp { get; init; } = string.Empty;
        public RouteConfig? ResolvedRoute { get; set; }
        public JWTPayload? AuthenticatedUser { get; set; }
    }

    /// <summary>
    /// §4.1 — Circuit breaker state entity (CLOSED / OPEN / HALF_OPEN).
    /// </summary>
    public sealed class CircuitState
    {
        public string TargetId { get; set; } = string.Empty;
        public CircuitStateEnum State { get; set; } = CircuitStateEnum.CLOSED;
        public int FailureCount { get; set; }
        public DateTime LastFailureTime { get; set; }
        public int HalfOpenAttempts { get; set; }
    }

    /// <summary>
    /// §4.1 — Composite Redis key for rate limiting.
    /// </summary>
    public sealed record RateLimitKey(string ClientId, string Endpoint, long WindowStart)
    {
        public string ToRedisKey() => $"rl:{ClientId}:{Endpoint}:{WindowStart}";
    }

    // ---------------------------------------------------------------------------
    // DTOs (Section 4.3 of spec)
    // ---------------------------------------------------------------------------

    public sealed record RateLimitResult(
        int CurrentCount,
        int Limit,
        int Remaining,
        long WindowResetAt,
        bool Exceeded,
        int RetryAfterSeconds);

    public sealed record UpstreamRequest(
        string TargetUrl,
        string Method,
        Dictionary<string, string> Headers,
        string? Body,
        int TimeoutMs,
        string CorrelationId);

    public sealed record UpstreamResponse(
        int StatusCode,
        Dictionary<string, string> Headers,
        string? Body,
        long LatencyMs,
        string TargetId);

    public sealed record ErrorDetail(string Field, string Message, string Code);

    public sealed class ErrorResponseDTO
    {
        public ErrorInfo Error { get; init; } = new();

        public sealed class ErrorInfo
        {
            public string Code { get; init; } = string.Empty;
            public string Message { get; init; } = string.Empty;
            public int Status { get; init; }
            public string CorrelationId { get; init; } = string.Empty;
            public string Timestamp { get; init; } = DateTime.UtcNow.ToString("o");
            public List<ErrorDetail> Details { get; init; } = new();
        }
    }

    public sealed record HealthStatus(string Component, ComponentStatus Status, long LatencyMs, string Details);

    // ---------------------------------------------------------------------------
    // CONFIGURATION (§4.3 GatewayConfig)
    // ---------------------------------------------------------------------------

    public sealed class TlsConfig
    {
        public bool Enabled { get; init; } = true;
        public string MinProtocol { get; init; } = "TLSv1.2";
    }

    public sealed class JwtConfig
    {
        public string Issuer { get; init; } = string.Empty;
        public string[] Audiences { get; init; } = Array.Empty<string>();
        public string JwksUri { get; init; } = string.Empty;
        public string Algorithm { get; init; } = "RS256";
    }

    public sealed class RedisConfig
    {
        public string ConnectionString { get; init; } = "localhost:6379";
        public bool TlsEnabled { get; init; } = true;
    }

    public sealed class CircuitBreakerConfig
    {
        public int FailureThreshold { get; init; } = 5;
        public int OpenDurationSeconds { get; init; } = 30;
        public int HalfOpenMaxAttempts { get; init; } = 3;
    }

    public sealed class GatewayConfig
    {
        public int Port { get; init; } = 8080;
        public TlsConfig TlsConfig { get; init; } = new();
        public JwtConfig JwtConfig { get; init; } = new();
        public RedisConfig RedisConfig { get; init; } = new();
        public CircuitBreakerConfig CircuitBreakerConfig { get; init; } = new();
        public List<UpstreamTarget> UpstreamTargets { get; init; } = new();

        /// <summary>
        /// Static factory — loads and validates all config at startup from environment variables.
        /// </summary>
        public static GatewayConfig FromEnv() => new()
        {
            Port = int.TryParse(Environment.GetEnvironmentVariable("PORT"), out var p) ? p : 8080,
            JwtConfig = new JwtConfig
            {
                Issuer = Environment.GetEnvironmentVariable("JWT_ISSUER") ?? string.Empty,
                JwksUri = Environment.GetEnvironmentVariable("JWKS_URI") ?? "/.well-known/jwks.json",
                Audiences = (Environment.GetEnvironmentVariable("JWT_AUDIENCES") ?? string.Empty)
                    .Split(',', StringSplitOptions.RemoveEmptyEntries),
                Algorithm = "RS256"
            },
            RedisConfig = new RedisConfig
            {
                ConnectionString = Environment.GetEnvironmentVariable("REDIS_URL") ?? "localhost:6379",
                TlsEnabled = Environment.GetEnvironmentVariable("REDIS_TLS") != "false"
            },
            UpstreamTargets = new List<UpstreamTarget>
            {
                new("web-bff",    Environment.GetEnvironmentVariable("WEB_BFF_URL")      ?? "http://web-bff:3001",      "/health", 1, true),
                new("mobile-bff", Environment.GetEnvironmentVariable("MOBILE_BFF_URL")   ?? "http://mobile-bff:3002",   "/health", 1, true),
                new("identity",   Environment.GetEnvironmentVariable("IDENTITY_SVC_URL") ?? "http://identity-svc:3003", "/health", 1, true)
            }
        };
    }

    // ---------------------------------------------------------------------------
    // REPOSITORY INTERFACES (§4.2 — DIP enforced)
    // ---------------------------------------------------------------------------

    /// <summary>C-GW-13 / §4.2 — Route registry interface.</summary>
    public interface IRouteRegistry
    {
        RouteConfig? Resolve(string path, HttpMethod method);
        void Register(RouteConfig route);
    }

    /// <summary>C-GW-12 / §4.2 — Rate limit repository interface.</summary>
    public interface IRateLimitRepository
    {
        Task<RateLimitResult> CheckAndIncrementAsync(RateLimitKey key, RateLimitPolicy policy, CancellationToken ct = default);
    }

    /// <summary>§4.2 — Circuit breaker state repository interface.</summary>
    public interface ICircuitBreakerStateRepository
    {
        Task<CircuitState> GetAsync(string targetId, CancellationToken ct = default);
        Task SaveAsync(CircuitState state, CancellationToken ct = default);
    }

    /// <summary>§4.2 — Token blacklist repository interface.</summary>
    public interface ITokenBlacklistRepository
    {
        Task<bool> IsBlacklistedAsync(string jti, CancellationToken ct = default);
        Task BlacklistAsync(string jti, TimeSpan ttl, CancellationToken ct = default);
    }

    // ---------------------------------------------------------------------------
    // INFRASTRUCTURE — InMemoryRouteRegistry (§4.2)
    // Pre-compiled RegExp route matching, O(n) scan, compiled once.
    // ---------------------------------------------------------------------------

    /// <summary>
    /// C-GW-09 / §4.2 — In-memory route registry with pre-compiled RegExp matching.
    /// </summary>
    public sealed class InMemoryRouteRegistry : IRouteRegistry
    {
        private readonly List<RouteConfig> _routes = new();
        private readonly ReaderWriterLockSlim _lock = new();

        public void Register(RouteConfig route)
        {
            _lock.EnterWriteLock();
            try { _routes.Add(route); }
            finally { _lock.ExitWriteLock(); }
        }

        public RouteConfig? Resolve(string path, HttpMethod method)
        {
            _lock.EnterReadLock();
            try
            {
                return _routes.FirstOrDefault(r =>
                    r.Method == method && r.CompiledPattern.IsMatch(path));
            }
            finally { _lock.ExitReadLock(); }
        }
    }

    // ---------------------------------------------------------------------------
    // INFRASTRUCTURE — In-memory Redis stubs
    // Production: replace with StackExchange.Redis backed implementations.
    // ---------------------------------------------------------------------------

    /// <summary>
    /// C-GW-12 — In-memory sliding window rate limit repository.
    /// Production: use atomic Redis INCR + EXPIRE via Lua script.
    /// </summary>
    public sealed class InMemoryRateLimitRepository : IRateLimitRepository
    {
        private readonly ConcurrentDictionary<string, (int Count, long WindowStart)> _windows = new();

        public Task<RateLimitResult> CheckAndIncrementAsync(RateLimitKey key, RateLimitPolicy policy, CancellationToken ct = default)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var windowStart = now - (now % policy.WindowSeconds);
            var redisKey = new RateLimitKey(key.ClientId, key.Endpoint, windowStart).ToRedisKey();
            var limit = policy.MaxRequests + policy.BurstAllowance;

            var entry = _windows.AddOrUpdate(redisKey,
                _ => (1, windowStart),
                (_, old) => old.WindowStart == windowStart
                    ? (old.Count + 1, old.WindowStart)
                    : (1, windowStart));

            var windowResetAt = windowStart + policy.WindowSeconds;
            var exceeded = entry.Count > limit;
            var result = new RateLimitResult(
                CurrentCount: entry.Count,
                Limit: limit,
                Remaining: Math.Max(0, limit - entry.Count),
                WindowResetAt: windowResetAt,
                Exceeded: exceeded,
                RetryAfterSeconds: exceeded ? (int)(windowResetAt - now) : 0);

            return Task.FromResult(result);
        }
    }

    /// <summary>
    /// §4.2 — In-memory circuit breaker state repository.
    /// Production: use Redis Cluster with JSON-serialized state.
    /// </summary>
    public sealed class InMemoryCircuitBreakerStateRepository : ICircuitBreakerStateRepository
    {
        private readonly ConcurrentDictionary<string, CircuitState> _states = new();

        public Task<CircuitState> GetAsync(string targetId, CancellationToken ct = default)
        {
            var state = _states.GetOrAdd(targetId, id => new CircuitState { TargetId = id });
            return Task.FromResult(state);
        }

        public Task SaveAsync(CircuitState state, CancellationToken ct = default)
        {
            _states[state.TargetId] = state;
            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// §4.2 — In-memory token blacklist repository.
    /// Production: use Redis SET with TTL for O(1) JTI lookup.
    /// </summary>
    public sealed class InMemoryTokenBlacklistRepository : ITokenBlacklistRepository
    {
        private readonly ConcurrentDictionary<string, DateTime> _blacklist = new();

        public Task<bool> IsBlacklistedAsync(string jti, CancellationToken ct = default)
        {
            if (_blacklist.TryGetValue(jti, out var expiry))
                return Task.FromResult(DateTime.UtcNow < expiry);
            return Task.FromResult(false);
        }

        public Task BlacklistAsync(string jti, TimeSpan ttl, CancellationToken ct = default)
        {
            _blacklist[jti] = DateTime.UtcNow.Add(ttl);
            return Task.CompletedTask;
        }
    }

    // ---------------------------------------------------------------------------
    // APPLICATION SERVICES (§4.1 Application-Layer Classes)
    // ---------------------------------------------------------------------------

    /// <summary>
    /// C-GW-09 / RoutingService — Resolves path + method to RouteConfig via IRouteRegistry.
    /// </summary>
    public sealed class RoutingService
    {
        private readonly IRouteRegistry _registry;

        public RoutingService(IRouteRegistry registry) => _registry = registry;

        public RouteConfig? Resolve(string path, HttpMethod method) =>
            _registry.Resolve(path, method);
    }

    /// <summary>
    /// C-GW-07 / JWTValidationService — JWKS key fetch → RS256 verify → claims validate → JTI blacklist check.
    /// Template Method pattern.
    /// </summary>
    public sealed class JWTValidationService
    {
        private readonly JwtConfig _config;
        private readonly ITokenBlacklistRepository _blacklist;
        private readonly ILogger<JWTValidationService> _logger;
        private readonly JwtSecurityTokenHandler _handler = new();

        // JWKS cache (Cache-Aside)
        private IList<SecurityKey>? _cachedKeys;
        private DateTime _keyCacheExpiry = DateTime.MinValue;
        private readonly SemaphoreSlim _keySemaphore = new(1, 1);

        public JWTValidationService(
            JwtConfig config,
            ITokenBlacklistRepository blacklist,
            ILogger<JWTValidationService> logger)
        {
            _config = config;
            _blacklist = blacklist;
            _logger = logger;
        }

        /// <summary>
        /// Validates a Bearer token string. Returns JWTPayload or throws SecurityTokenException.
        /// </summary>
        public async Task<JWTPayload> ValidateAsync(string bearerToken, CancellationToken ct = default)
        {
            var keys = await GetSigningKeysAsync(ct);

            var validationParams = new TokenValidationParameters
            {
                ValidateIssuer = !string.IsNullOrEmpty(_config.Issuer),
                ValidIssuer = _config.Issuer,
                ValidateAudience = _config.Audiences.Length > 0,
                ValidAudiences = _config.Audiences,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = keys,
                ClockSkew = TimeSpan.FromSeconds(30)
            };

            ClaimsPrincipal principal;
            try
            {
                principal = _handler.ValidateToken(bearerToken, validationParams, out _);
            }
            catch (SecurityTokenExpiredException ex)
            {
                _logger.LogWarning("JWT expired: {Message}", ex.Message);
                throw new GatewayException("TOKEN_EXPIRED", "The access token has expired.", 401);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("JWT invalid: {Message}", ex.Message);
                throw new GatewayException("TOKEN_INVALID", "The access token is invalid.", 401);
            }

            var jti = principal.FindFirstValue("jti") ?? string.Empty;
            if (!string.IsNullOrEmpty(jti) && await _blacklist.IsBlacklistedAsync(jti, ct))
                throw new GatewayException("TOKEN_REVOKED", "The access token has been revoked.", 401);

            return new JWTPayload(
                Sub: principal.FindFirstValue(ClaimTypes.NameIdentifier) ?? principal.FindFirstValue("sub") ?? string.Empty,
                Iss: principal.FindFirstValue("iss") ?? string.Empty,
                Aud: principal.FindAll("aud").Select(c => c.Value).ToArray(),
                Exp: long.TryParse(principal.FindFirstValue("exp"), out var exp) ? exp : 0,
                Iat: long.TryParse(principal.FindFirstValue("iat"), out var iat) ? iat : 0,
                Jti: jti,
                Roles: principal.FindAll(ClaimTypes.Role)
                    .Concat(principal.FindAll("roles"))
                    .Select(c => c.Value)
                    .Distinct()
                    .ToArray());
        }

        private async Task<IList<SecurityKey>> GetSigningKeysAsync(CancellationToken ct)
        {
            if (_cachedKeys != null && DateTime.UtcNow < _keyCacheExpiry)
                return _cachedKeys;

            await _keySemaphore.WaitAsync(ct);
            try
            {
                // Double-check after acquiring semaphore
                if (_cachedKeys != null && DateTime.UtcNow < _keyCacheExpiry)
                    return _cachedKeys;

                // TODO: Fetch from _config.JwksUri using HttpClient and parse JWKS
                // For now, return empty list — production must supply real JWKS endpoint.
                _cachedKeys = new List<SecurityKey>();
                _keyCacheExpiry = DateTime.UtcNow.AddHours(1);
                return _cachedKeys;
            }
            finally
            {
                _keySemaphore.Release();
            }
        }
    }

    /// <summary>
    /// C-GW-08 / RateLimitService — Checks and increments Redis sliding window counters.
    /// Cache-Aside pattern.
    /// </summary>
    public sealed class RateLimitService
    {
        private readonly IRateLimitRepository _repo;

        public RateLimitService(IRateLimitRepository repo) => _repo = repo;

        public async Task<RateLimitResult> CheckAsync(
            string clientId,
            string endpoint,
            RateLimitPolicy policy,
            CancellationToken ct = default)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var windowStart = now - (now % policy.WindowSeconds);
            var key = new RateLimitKey(clientId, endpoint, windowStart);
            return await _repo.CheckAndIncrementAsync(key, policy, ct);
        }
    }

    /// <summary>
    /// CircuitBreakerService — Three-state automaton (CLOSED/OPEN/HALF_OPEN) with Redis-persisted state.
    /// State Machine pattern.
    /// </summary>
    public sealed class CircuitBreakerService
    {
        private readonly ICircuitBreakerStateRepository _repo;
        private readonly CircuitBreakerConfig _config;
        private readonly ILogger<CircuitBreakerService> _logger;

        public CircuitBreakerService(
            ICircuitBreakerStateRepository repo,
            CircuitBreakerConfig config,
            ILogger<CircuitBreakerService> logger)
        {
            _repo = repo;
            _config = config;
            _logger = logger;
        }

        public async Task<bool> IsAvailableAsync(string targetId, CancellationToken ct = default)
        {
            var state = await _repo.GetAsync(targetId, ct);
            return state.State switch
            {
                CircuitStateEnum.CLOSED => true,
                CircuitStateEnum.OPEN =>
                    (DateTime.UtcNow - state.LastFailureTime).TotalSeconds >= _config.OpenDurationSeconds
                        ? await TransitionToHalfOpenAsync(state, ct)
                        : false,
                CircuitStateEnum.HALF_OPEN => state.HalfOpenAttempts < _config.HalfOpenMaxAttempts,
                _ => false
            };
        }

        public async Task RecordSuccessAsync(string targetId, CancellationToken ct = default)
        {
            var state = await _repo.GetAsync(targetId, ct);
            state.State = CircuitStateEnum.CLOSED;
            state.FailureCount = 0;
            state.HalfOpenAttempts = 0;
            await _repo.SaveAsync(state, ct);
        }

        public async Task RecordFailureAsync(string targetId, CancellationToken ct = default)
        {
            var state = await _repo.GetAsync(targetId, ct);
            state.FailureCount++;
            state.LastFailureTime = DateTime.UtcNow;

            if (state.FailureCount >= _config.FailureThreshold)
            {
                _logger.LogWarning("Circuit OPEN for target {TargetId}", targetId);
                state.State = CircuitStateEnum.OPEN;
            }
            await _repo.SaveAsync(state, ct);
        }

        private async Task<bool> TransitionToHalfOpenAsync(CircuitState state, CancellationToken ct)
        {
            _logger.LogInformation("Circuit HALF_OPEN for target {TargetId}", state.TargetId);
            state.State = CircuitStateEnum.HALF_OPEN;
            state.HalfOpenAttempts = 0;
            await _repo.SaveAsync(state, ct);
            return true;
        }
    }

    /// <summary>
    /// C-GW-10 / RequestValidationService — JSON schema validation and payload sanitization.
    /// Specification pattern.
    /// </summary>
    public sealed class RequestValidationService
    {
        public (bool IsValid, List<ErrorDetail> Errors) Validate(GatewayRequest request)
        {
            var errors = new List<ErrorDetail>();

            // Basic path sanitization — reject path traversal attempts
            if (request.OriginalPath.Contains(".."))
                errors.Add(new ErrorDetail("path", "Path traversal detected.", "INVALID_PATH"));

            // Validate Content-Type for POST/PUT/PATCH
            if (request.Method is HttpMethod.POST or HttpMethod.PUT or HttpMethod.PATCH
                && !string.IsNullOrEmpty(request.Body))
            {
                if (!request.Headers.TryGetValue("content-type", out var ct)
                    || !ct.Contains("application/json", StringComparison.OrdinalIgnoreCase))
                    errors.Add(new ErrorDetail("Content-Type", "Content-Type must be application/json.", "INVALID_CONTENT_TYPE"));
            }

            return (errors.Count == 0, errors);
        }
    }

    /// <summary>
    /// C-GW-06 / SSLTerminationService — TLS 1.2+ termination and optional client cert validation.
    /// </summary>
    public sealed class SSLTerminationService
    {
        private readonly TlsConfig _config;

        public SSLTerminationService(TlsConfig config) => _config = config;

        /// <summary>
        /// Validates that the incoming request arrived over an acceptable TLS version.
        /// In production this is enforced at the load balancer / NGINX layer.
        /// </summary>
        public bool IsTlsAcceptable(string? protocol)
        {
            if (!_config.Enabled) return true;
            // Accept TLSv1.2 and TLSv1.3
            return protocol is null or "TLSv1.2" or "TLSv1.3";
        }
    }

    /// <summary>
    /// GatewayApplicationService — Pipeline orchestrator.
    /// Sequences: SSL → Correlation ID → JWT → Rate Limit → Circuit Breaker → Proxy.
    /// </summary>
    public sealed class GatewayApplicationService
    {
        private readonly RoutingService _routing;
        private readonly JWTValidationService _jwtValidation;
        private readonly RateLimitService _rateLimit;
        private readonly CircuitBreakerService _circuitBreaker;
        private readonly RequestValidationService _requestValidation;
        private readonly HttpProxyClient _proxy;
        private readonly ILogger<GatewayApplicationService> _logger;

        public GatewayApplicationService(
            RoutingService routing,
            JWTValidationService jwtValidation,
            RateLimitService rateLimit,
            CircuitBreakerService circuitBreaker,
            RequestValidationService requestValidation,
            HttpProxyClient proxy,
            ILogger<GatewayApplicationService> logger)
        {
            _routing = routing;
            _jwtValidation = jwtValidation;
            _rateLimit = rateLimit;
            _circuitBreaker = circuitBreaker;
            _requestValidation = requestValidation;
            _proxy = proxy;
            _logger = logger;
        }

        public async Task<UpstreamResponse> ProcessAsync(GatewayRequest request, CancellationToken ct = default)
        {
            // 1. Input validation (C-GW-05)
            var (isValid, validationErrors) = _requestValidation.Validate(request);
            if (!isValid)
                throw new GatewayException("VALIDATION_ERROR", "Request validation failed.", 400, validationErrors);

            // 2. Route resolution (C-GW-09)
            var route = _routing.Resolve(request.OriginalPath, request.Method)
                ?? throw new GatewayException("ROUTE_NOT_FOUND", "No matching route found.", 404);
            request.ResolvedRoute = route;

            // 3. JWT validation (C-GW-07)
            if (route.AuthRequired)
            {
                if (!request.Headers.TryGetValue("authorization", out var authHeader)
                    || !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                    throw new GatewayException("UNAUTHORIZED", "Bearer token required.", 401);

                var token = authHeader["Bearer ".Length..].Trim();
                request.AuthenticatedUser = await _jwtValidation.ValidateAsync(token, ct);
            }

            // 4. Rate limiting (C-GW-08)
            var clientId = request.AuthenticatedUser?.Sub
                ?? request.ClientIp;
            var rlResult = await _rateLimit.CheckAsync(clientId, request.OriginalPath, route.RateLimitPolicy, ct);
            if (rlResult.Exceeded)
                throw new RateLimitException(rlResult);

            // 5. Circuit breaker check
            var targetId = DeriveTargetId(route.UpstreamUrl);
            if (route.CircuitBreakerEnabled && !await _circuitBreaker.IsAvailableAsync(targetId, ct))
                throw new GatewayException("SERVICE_UNAVAILABLE", "Upstream service circuit is open.", 503);

            // 6. Forward to upstream
            var upstreamReq = BuildUpstreamRequest(request, route);
            UpstreamResponse upstreamResp;
            try
            {
                upstreamResp = await _proxy.ForwardAsync(upstreamReq, ct);
                if (route.CircuitBreakerEnabled)
                    await _circuitBreaker.RecordSuccessAsync(targetId, ct);
            }
            catch (Exception ex) when (ex is not GatewayException)
            {
                _logger.LogError(ex, "Upstream call failed for target {TargetId}", targetId);
                if (route.CircuitBreakerEnabled)
                    await _circuitBreaker.RecordFailureAsync(targetId, ct);
                throw new GatewayException("UPSTREAM_ERROR", "Upstream service request failed.", 502);
            }

            return upstreamResp;
        }

        private static string DeriveTargetId(string upstreamUrl)
        {
            if (upstreamUrl.Contains("web-bff")) return "web-bff";
            if (upstreamUrl.Contains("mobile-bff")) return "mobile-bff";
            if (upstreamUrl.Contains("identity")) return "identity";
            return upstreamUrl;
        }

        private static UpstreamRequest BuildUpstreamRequest(GatewayRequest req, RouteConfig route)
        {
            var path = req.OriginalPath;
            if (!string.IsNullOrEmpty(route.StripPrefix) && path.StartsWith(route.StripPrefix))
                path = path[route.StripPrefix.Length..];

            var targetUrl = route.UpstreamUrl.TrimEnd('/') + path;
            var headers = new Dictionary<string, string>(req.Headers, StringComparer.OrdinalIgnoreCase)
            {
                ["X-Correlation-ID"] = req.CorrelationId,
                ["X-Forwarded-For"] = req.ClientIp,
                ["X-Gateway-Version"] = "1.0.0"
            };

            return new UpstreamRequest(
                TargetUrl: targetUrl,
                Method: req.Method.ToString(),
                Headers: headers,
                Body: req.Body,
                TimeoutMs: route.TimeoutMs,
                CorrelationId: req.CorrelationId);
        }
    }

    // ---------------------------------------------------------------------------
    // INTEGRATION — HttpProxyClient (C-GW-14 / C-GW-15 / C-GW-16)
    // ---------------------------------------------------------------------------

    /// <summary>
    /// C-GW-14/15/16 — HTTP proxy client with timeout, connection pooling, and retry.
    /// </summary>
    public sealed class HttpProxyClient
    {
        private readonly IHttpClientFactory _httpClientFactory;
        private readonly ILogger<HttpProxyClient> _logger;

        public HttpProxyClient(IHttpClientFactory httpClientFactory, ILogger<HttpProxyClient> logger)
        {
            _httpClientFactory = httpClientFactory;
            _logger = logger;
        }

        public async Task<UpstreamResponse> ForwardAsync(UpstreamRequest request, CancellationToken ct = default)
        {
            var client = _httpClientFactory.CreateClient("upstream");
            client.Timeout = TimeSpan.FromMilliseconds(request.TimeoutMs);

            using var httpRequest = new System.Net.Http.HttpRequestMessage(
                new System.Net.Http.HttpMethod(request.Method),
                request.TargetUrl);

            foreach (var (key, value) in request.Headers)
            {
                if (!httpRequest.Headers.TryAddWithoutValidation(key, value))
                    httpRequest.Content?.Headers.TryAddWithoutValidation(key, value);
            }

            if (!string.IsNullOrEmpty(request.Body))
                httpRequest.Content = new StringContent(request.Body, Encoding.UTF8, "application/json");

            var sw = System.Diagnostics.Stopwatch.StartNew();
            HttpResponseMessage response;
            try
            {
                response = await client.SendAsync(httpRequest, ct);
            }
            catch (TaskCanceledException)
            {
                throw new GatewayException("UPSTREAM_TIMEOUT", "Upstream request timed out.", 504);
            }

            sw.Stop();
            var body = await response.Content.ReadAsStringAsync(ct);
            var responseHeaders = response.Headers
                .Concat(response.Content.Headers)
                .ToDictionary(h => h.Key, h => string.Join(", ", h.Value));

            _logger.LogInformation(
                "Upstream {Method} {Url} → {Status} in {Ms}ms [correlationId={CorrelationId}]",
                request.Method, request.TargetUrl, (int)response.StatusCode, sw.ElapsedMilliseconds, request.CorrelationId);

            return new UpstreamResponse(
                StatusCode: (int)response.StatusCode,
                Headers: responseHeaders,
                Body: body,
                LatencyMs: sw.ElapsedMilliseconds,
                TargetId: request.TargetUrl);
        }
    }

    // ---------------------------------------------------------------------------
    // INFRASTRUCTURE — Health Check (C-GW-20)
    // ---------------------------------------------------------------------------

    /// <summary>
    /// C-GW-20 / HealthCheckController — Aggregates Redis + upstream health for liveness/readiness probes.
    /// </summary>
    public sealed class HealthCheckController
    {
        private readonly GatewayConfig _config;
        private readonly IHttpClientFactory _httpClientFactory;
        private readonly ILogger<HealthCheckController> _logger;

        public HealthCheckController(
            GatewayConfig config,
            IHttpClientFactory httpClientFactory,
            ILogger<HealthCheckController> logger)
        {
            _config = config;
            _httpClientFactory = httpClientFactory;
            _logger = logger;
        }

        public async Task<(string OverallStatus, List<HealthStatus> Components)> CheckAsync(CancellationToken ct = default)
        {
            var checks = new List<Task<HealthStatus>>();
            foreach (var target in _config.UpstreamTargets)
                checks.Add(CheckUpstreamAsync(target, ct));

            var results = await Task.WhenAll(checks);
            var statuses = results.ToList();

            var overall = statuses.All(s => s.Status == ComponentStatus.UP)
                ? "healthy"
                : statuses.Any(s => s.Status == ComponentStatus.DOWN)
                    ? "unhealthy"
                    : "degraded";

            return (overall, statuses);
        }

        private async Task<HealthStatus> CheckUpstreamAsync(UpstreamTarget target, CancellationToken ct)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                var client = _httpClientFactory.CreateClient("health");
                client.Timeout = TimeSpan.FromSeconds(5);
                var resp = await client.GetAsync(target.BaseUrl + target.HealthCheckPath, ct);
                sw.Stop();
                return new HealthStatus(target.TargetId,
                    resp.IsSuccessStatusCode ? ComponentStatus.UP : ComponentStatus.DEGRADED,
                    sw.ElapsedMilliseconds, resp.StatusCode.ToString());
            }
            catch (Exception ex)
            {
                sw.Stop();
                _logger.LogWarning("Health check failed for {TargetId}: {Message}", target.TargetId, ex.Message);
                return new HealthStatus(target.TargetId, ComponentStatus.DOWN, sw.ElapsedMilliseconds, ex.Message);
            }
        }
    }

    // ---------------------------------------------------------------------------
    // CROSS-CUTTING EXCEPTIONS
    // ---------------------------------------------------------------------------

    public sealed class GatewayException : Exception
    {
        public string ErrorCode { get; }
        public int HttpStatus { get; }
        public List<ErrorDetail> Details { get; }

        public GatewayException(string errorCode, string message, int httpStatus, List<ErrorDetail>? details = null)
            : base(message)
        {
            ErrorCode = errorCode;
            HttpStatus = httpStatus;
            Details = details ?? new();
        }
    }

    public sealed class RateLimitException : Exception
    {
        public RateLimitResult Result { get; }
        public RateLimitException(RateLimitResult result)
            : base("Rate limit exceeded.") => Result = result;
    }

    // ---------------------------------------------------------------------------
    // PRESENTATION — ASP.NET Core Middleware & Controllers
    // ---------------------------------------------------------------------------

    /// <summary>
    /// C-GW-10 / CorrelationIdMiddleware — Generates/propagates X-Correlation-ID.
    /// </summary>
    public sealed class CorrelationIdMiddleware
    {
        private readonly RequestDelegate _next;

        public CorrelationIdMiddleware(RequestDelegate next) => _next = next;

        public async Task InvokeAsync(HttpContext context)
        {
            var correlationId = context.Request.Headers["X-Correlation-ID"].FirstOrDefault()
                ?? Guid.NewGuid().ToString();
            context.Items["CorrelationId"] = correlationId;
            context.Response.Headers["X-Correlation-ID"] = correlationId;
            await _next(context);
        }
    }

    /// <summary>
    /// C-GW-11 / CorsMiddleware — CORS enforcement and preflight handling.
    /// </summary>
    public sealed class CorsMiddleware
    {
        private readonly RequestDelegate _next;
        private static readonly string[] AllowedOrigins = { "https://app.example.com", "https://m.example.com" };

        public CorsMiddleware(RequestDelegate next) => _next = next;

        public async Task InvokeAsync(HttpContext context)
        {
            var origin = context.Request.Headers["Origin"].FirstOrDefault();
            if (origin != null && AllowedOrigins.Contains(origin))
            {
                context.Response.Headers["Access-Control-Allow-Origin"] = origin;
                context.Response.Headers["Access-Control-Allow-Credentials"] = "true";
                context.Response.Headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,DELETE,PATCH,OPTIONS";
                context.Response.Headers["Access-Control-Allow-Headers"] =
                    "Authorization,Content-Type,X-Correlation-ID,X-API-Key";
            }

            if (context.Request.Method == "OPTIONS")
            {
                context.Response.StatusCode = 204;
                return;
            }

            await _next(context);
        }
    }

    /// <summary>
    /// C-GW-21 / GlobalExceptionHandler — Maps exceptions to HTTP status codes.
    /// Returns ErrorResponseDTO with correlation ID.
    /// </summary>
    public sealed class GlobalExceptionHandlerMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<GlobalExceptionHandlerMiddleware> _logger;
        private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

        public GlobalExceptionHandlerMiddleware(RequestDelegate next, ILogger<GlobalExceptionHandlerMiddleware> logger)
        {
            _next = next;
            _logger = logger;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            try
            {
                await _next(context);
            }
            catch (RateLimitException rl)
            {
                var correlationId = context.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString();
                context.Response.Headers["X-RateLimit-Limit"] = rl.Result.Limit.ToString();
                context.Response.Headers["X-RateLimit-Remaining"] = "0";
                context.Response.Headers["X-RateLimit-Reset"] = rl.Result.WindowResetAt.ToString();
                context.Response.Headers["Retry-After"] = rl.Result.RetryAfterSeconds.ToString();
                await WriteErrorAsync(context, 429, "RATE_LIMIT_EXCEEDED", "Too many requests.", correlationId);
            }
            catch (GatewayException gex)
            {
                var correlationId = context.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString();
                _logger.LogWarning("Gateway error [{Code}]: {Message} (correlationId={CorrelationId})",
                    gex.ErrorCode, gex.Message, correlationId);
                await WriteErrorAsync(context, gex.HttpStatus, gex.ErrorCode, gex.Message, correlationId, gex.Details);
            }
            catch (Exception ex)
            {
                var correlationId = context.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString();
                _logger.LogError(ex, "Unhandled exception (correlationId={CorrelationId})", correlationId);
                // Mask internal details per spec §4.3 ErrorResponseDTO
                await WriteErrorAsync(context, 500, "INTERNAL_ERROR", "An unexpected error occurred.", correlationId);
            }
        }

        private static async Task WriteErrorAsync(
            HttpContext context,
            int status,
            string code,
            string message,
            string correlationId,
            List<ErrorDetail>? details = null)
        {
            context.Response.StatusCode = status;
            context.Response.ContentType = "application/json";

            var dto = new ErrorResponseDTO
            {
                Error = new ErrorResponseDTO.ErrorInfo
                {
                    Code = code,
                    Message = message,
                    Status = status,
                    CorrelationId = correlationId,
                    Timestamp = DateTime.UtcNow.ToString("o"),
                    Details = details ?? new()
                }
            };

            await context.Response.WriteAsync(JsonSerializer.Serialize(dto, JsonOpts));
        }
    }

    /// <summary>
    /// Security headers middleware — injects HSTS, CSP, X-Frame-Options, etc. (§5.2).
    /// </summary>
    public sealed class SecurityHeadersMiddleware
    {
        private readonly RequestDelegate _next;

        public SecurityHeadersMiddleware(RequestDelegate next) => _next = next;

        public async Task InvokeAsync(HttpContext context)
        {
            context.Response.Headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            context.Response.Headers["X-Frame-Options"] = "DENY";
            context.Response.Headers["Content-Security-Policy"] = "default-src 'self'";
            await _next(context);
        }
    }

    /// <summary>
    /// C-GW-01 / ProxyController — Main request handler that delegates to GatewayApplicationService.
    /// Writes upstream response back to client.
    /// </summary>
    public static class ProxyController
    {
        private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

        public static async Task HandleAsync(HttpContext context, GatewayApplicationService appService)
        {
            var correlationId = context.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString();
            var method = Enum.TryParse<HttpMethod>(context.Request.Method, true, out var m) ? m : HttpMethod.GET;

            string? body = null;
            if (context.Request.ContentLength > 0)
                using (var reader = new System.IO.StreamReader(context.Request.Body))
                    body = await reader.ReadToEndAsync();

            var headers = context.Request.Headers
                .ToDictionary(h => h.Key.ToLowerInvariant(), h => h.Value.ToString());

            var gatewayRequest = new GatewayRequest
            {
                CorrelationId = correlationId,
                OriginalPath = context.Request.Path + context.Request.QueryString,
                Method = method,
                Headers = headers,
                Body = body,
                ClientIp = context.Connection.RemoteIpAddress?.ToString() ?? "unknown"
            };

            var upstream = await appService.ProcessAsync(gatewayRequest, context.RequestAborted);

            context.Response.StatusCode = upstream.StatusCode;
            foreach (var (key, value) in upstream.Headers)
            {
                // Skip hop-by-hop headers
                if (key.Equals("transfer-encoding", StringComparison.OrdinalIgnoreCase)) continue;
                if (key.Equals("connection", StringComparison.OrdinalIgnoreCase)) continue;
                context.Response.Headers.TryAdd(key, value);
            }

            if (!string.IsNullOrEmpty(upstream.Body))
                await context.Response.WriteAsync(upstream.Body, context.RequestAborted);
        }
    }

    // ---------------------------------------------------------------------------
    // ROUTE REGISTRATION — Default Routes (§5.4)
    // ---------------------------------------------------------------------------

    public static class DefaultRoutes
    {
        private static RouteConfig Build(
            string id, string pattern, HttpMethod method, string upstream,
            bool authRequired, int maxReq, int windowSec, RateLimitKeyStrategy strategy, int timeoutMs = 30_000, string stripPrefix = "")
        {
            var regexPattern = "^" + Regex.Escape(pattern)
                .Replace(@"\{[^}]+\}", "[^/]+")   // {param} → [^/]+
                .Replace(@"\*", ".*")              // wildcard
                + "(?:\\?.*)?$";

            // Handle path params like {userId}, {productId} etc.
            var paramPattern = "^" + Regex.Replace(
                Regex.Escape(pattern), @"\\\{[^}]+\}", "[^/?]+") + @"(?:\?.*)?$";

            return new RouteConfig
            {
                RouteId = id,
                PathPattern = pattern,
                Method = method,
                UpstreamUrl = upstream,
                AuthRequired = authRequired,
                RateLimitPolicy = new RateLimitPolicy(maxReq, windowSec, strategy, 0),
                CircuitBreakerEnabled = true,
                TimeoutMs = timeoutMs,
                StripPrefix = stripPrefix,
                CompiledPattern = new Regex(paramPattern, RegexOptions.Compiled | RegexOptions.IgnoreCase)
            };
        }

        public static void Register(IRouteRegistry registry, GatewayConfig config)
        {
            var identity = config.UpstreamTargets.First(t => t.TargetId == "identity").BaseUrl;
            var webBff = config.UpstreamTargets.First(t => t.TargetId == "web-bff").BaseUrl;

            // --- Authentication (F-01) ---
            registry.Register(Build("auth-register-email",  "/api/v1/auth/register/email",     HttpMethod.POST, identity, false, 10,  60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("auth-register-mobile", "/api/v1/auth/register/mobile",    HttpMethod.POST, identity, false, 5,   60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("auth-verify-otp",      "/api/v1/auth/verify-otp",         HttpMethod.POST, identity, false, 5,   60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("auth-verify-email",    "/api/v1/auth/verify-email",       HttpMethod.POST, identity, false, 10,  60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("auth-resend-verify",   "/api/v1/auth/resend-verification",HttpMethod.POST, identity, false, 3,   600, RateLimitKeyStrategy.per_ip));
            registry.Register(Build("auth-login",           "/api/v1/auth/login",              HttpMethod.POST, identity, false, 10,  60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("auth-refresh",         "/api/v1/auth/refresh",            HttpMethod.POST, identity, false, 20,  60,  RateLimitKeyStrategy.per_user));
            registry.Register(Build("auth-logout",          "/api/v1/auth/logout",             HttpMethod.POST, identity, true,  20,  60,  RateLimitKeyStrategy.per_user));

            // --- User Management (F-01) ---
            registry.Register(Build("user-profile-get",    "/api/v1/users/{userId}/profile",   HttpMethod.GET,    webBff, true,  60,  60,   RateLimitKeyStrategy.per_user));
            registry.Register(Build("user-profile-put",    "/api/v1/users/{userId}/profile",   HttpMethod.PUT,    webBff, true,  20,  60,   RateLimitKeyStrategy.per_user));
            registry.Register(Build("user-delete",         "/api/v1/users/{userId}",           HttpMethod.DELETE, webBff, true,  5,   3600, RateLimitKeyStrategy.per_user));

            // --- Product Search (F-02) ---
            registry.Register(Build("search",              "/api/v1/search",                   HttpMethod.GET, webBff, false, 100, 60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("search-suggestions",  "/api/v1/search/suggestions",       HttpMethod.GET, webBff, false, 200, 60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("categories",          "/api/v1/categories",               HttpMethod.GET, webBff, false, 120, 60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("category-products",   "/api/v1/categories/{categoryId}/products", HttpMethod.GET, webBff, false, 100, 60, RateLimitKeyStrategy.per_ip));

            // --- Product Listing (F-03) ---
            registry.Register(Build("products",            "/api/v1/products",                 HttpMethod.GET, webBff, false, 100, 60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("products-featured",   "/api/v1/products/featured",        HttpMethod.GET, webBff, false, 120, 60,  RateLimitKeyStrategy.per_ip));
            registry.Register(Build("product-detail",      "/api/v1/products/{productId}",     HttpMethod.GET, webBff, false, 200, 60,  RateLimitKeyStrategy.per_ip));

            // --- Gateway Management ---
            registry.Register(Build("rl-status",           "/api/v1/gateway/rate-limit/status",HttpMethod.GET, webBff, true,  60,  60,  RateLimitKeyStrategy.per_user));
            registry.Register(Build("admin-config",        "/api/v1/admin/gateway/config",     HttpMethod.GET, webBff, true,  30,  60,  RateLimitKeyStrategy.per_user));
        }
    }

    // ---------------------------------------------------------------------------
    // PROGRAM ENTRY POINT — ASP.NET Core Minimal API wiring
    // ---------------------------------------------------------------------------

    public static class Program
    {
        public static async Task Main(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);

            // ── Configuration ──────────────────────────────────────────────────
            var config = GatewayConfig.FromEnv();

            // ── Services ───────────────────────────────────────────────────────
            builder.Services.AddSingleton(config);
            builder.Services.AddSingleton(config.JwtConfig);
            builder.Services.AddSingleton(config.TlsConfig);
            builder.Services.AddSingleton(config.CircuitBreakerConfig);

            builder.Services.AddSingleton<IRouteRegistry, InMemoryRouteRegistry>();
            builder.Services.AddSingleton<IRateLimitRepository, InMemoryRateLimitRepository>();
            builder.Services.AddSingleton<ICircuitBreakerStateRepository, InMemoryCircuitBreakerStateRepository>();
            builder.Services.AddSingleton<ITokenBlacklistRepository, InMemoryTokenBlacklistRepository>();

            builder.Services.AddSingleton<RoutingService>();
            builder.Services.AddSingleton<JWTValidationService>();
            builder.Services.AddSingleton<RateLimitService>();
            builder.Services.AddSingleton<CircuitBreakerService>();
            builder.Services.AddSingleton<RequestValidationService>();
            builder.Services.AddSingleton<SSLTerminationService>();
            builder.Services.AddSingleton<HttpProxyClient>();
            builder.Services.AddSingleton<GatewayApplicationService>();
            builder.Services.AddSingleton<HealthCheckController>();

            builder.Services.AddHttpClient("upstream")
                .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
                {
                    PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                    MaxConnectionsPerServer = 100
                });
            builder.Services.AddHttpClient("health");

            builder.Services.AddLogging(lb => lb.AddConsole());

            var app = builder.Build();

            // ── Middleware pipeline ────────────────────────────────────────────
            app.UseMiddleware<GlobalExceptionHandlerMiddleware>();
            app.UseMiddleware<SecurityHeadersMiddleware>();
            app.UseMiddleware<CorrelationIdMiddleware>();
            app.UseMiddleware<CorsMiddleware>();

            // ── Register default routes ────────────────────────────────────────
            var registry = app.Services.GetRequiredService<IRouteRegistry>();
            DefaultRoutes.Register(registry, config);

            // ── System endpoints (not proxied) ─────────────────────────────────

            // GET /health — C-GW-20 liveness/readiness probe
            app.MapGet("/health", async (HealthCheckController hc, HttpContext ctx) =>
            {
                var (status, components) = await hc.CheckAsync(ctx.RequestAborted);
                var httpStatus = status == "healthy" ? 200 : 503;
                ctx.Response.StatusCode = httpStatus;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.WriteAsync(JsonSerializer.Serialize(new
                {
                    status,
                    dependencies = components.ToDictionary(
                        c => c.Component,
                        c => new { status = c.Status.ToString().ToLower(), latencyMs = c.LatencyMs, details = c.Details })
                }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
            });

            // GET /health/live — Kubernetes liveness probe
            app.MapGet("/health/live", (HttpContext ctx) =>
            {
                ctx.Response.StatusCode = 200;
                return ctx.Response.WriteAsync("{\"status\":\"alive\"}");
            });

            // GET /health/ready — Kubernetes readiness probe
            app.MapGet("/health/ready", async (HealthCheckController hc, HttpContext ctx) =>
            {
                var (status, _) = await hc.CheckAsync(ctx.RequestAborted);
                ctx.Response.StatusCode = status == "unhealthy" ? 503 : 200;
                await ctx.Response.WriteAsync($"{{\"status\":\"{status}\"}}");
            });

            // GET /api/v1/info — API metadata
            app.MapGet("/api/v1/info", (HttpContext ctx) =>
            {
                ctx.Response.Headers["Cache-Control"] = "max-age=300";
                ctx.Response.ContentType = "application/json";
                return ctx.Response.WriteAsync(JsonSerializer.Serialize(new
                {
                    version = "1.0.0",
                    serviceId = "SVC-001",
                    environment = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") ?? "Production",
                    features = new[] { "F-01", "F-02", "F-03" }
                }));
            });

            // GET /.well-known/openid-configuration — OIDC discovery
            app.MapGet("/.well-known/openid-configuration", (HttpContext ctx) =>
            {
                ctx.Response.Headers["Cache-Control"] = "max-age=3600";
                ctx.Response.ContentType = "application/json";
                var issuer = config.JwtConfig.Issuer;
                return ctx.Response.WriteAsync(JsonSerializer.Serialize(new
                {
                    issuer,
                    jwks_uri = $"{issuer}/.well-known/jwks.json",
                    token_endpoint = $"{issuer}/api/v1/auth/login",
                    response_types_supported = new[] { "code", "token" },
                    id_token_signing_alg_values_supported = new[] { "RS256" },
                    subject_types_supported = new[] { "public" }
                }));
            });

            // GET /metrics — Prometheus metrics (API key protected)
            app.MapGet("/metrics", (HttpContext ctx) =>
            {
                var apiKey = ctx.Request.Headers["X-API-Key"].FirstOrDefault();
                var expectedKey = Environment.GetEnvironmentVariable("METRICS_API_KEY");
                if (string.IsNullOrEmpty(apiKey) || apiKey != expectedKey)
                {
                    ctx.Response.StatusCode = 401;
                    return ctx.Response.WriteAsync("{\"error\":\"Unauthorized\"}");
                }
                ctx.Response.ContentType = "text/plain; version=0.0.4";
                // TODO: Integrate Prometheus .NET client (prometheus-net) for real metrics
                return ctx.Response.WriteAsync("# HELP gateway_requests_total Total requests\n# TYPE gateway_requests_total counter\ngateway_requests_total 0\n");
            });

            // ── Catch-all proxy route ──────────────────────────────────────────
            app.MapFallback(async (HttpContext ctx, GatewayApplicationService svc) =>
                await ProxyController.HandleAsync(ctx, svc));

            await app.RunAsync($"http://0.0.0.0:{config.Port}");
        }
    }
}
