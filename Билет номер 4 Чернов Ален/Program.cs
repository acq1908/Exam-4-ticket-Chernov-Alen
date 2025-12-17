using System;
using System.Threading;
using System.Threading.Tasks;

namespace AuthIntegrationWithAdapters
{
  
    public interface IAuthProvider
    {
        Task<AuthResult> LoginAsync(LoginRequest request, CancellationToken ct = default);
        Task LogoutAsync(LogoutRequest request, CancellationToken ct = default);
        Task<TokenValidationResult> ValidateTokenAsync(TokenValidationRequest request, CancellationToken ct = default);
    }

    public sealed record LoginRequest(string Username, string Secret);
    public sealed record LogoutRequest(string SessionIdOrToken);
    public sealed record TokenValidationRequest(string Token);

    public sealed record AuthResult(
        bool Success,
        string? Token,
        string? SessionId,
        string? ProviderUserId,
        string? ErrorMessage);

    public sealed record TokenValidationResult(
        bool IsValid,
        string? ProviderUserId,
        DateTimeOffset? ExpiresAt,
        string? ErrorMessage);

   

    public sealed class OAuthSdkClient
    {
        public Task<(string accessToken, DateTimeOffset expiresAt, string userId)> SignInAsync(
            string login, string password, CancellationToken ct)
        {
            var token = "oauth_access_token_" + Guid.NewGuid().ToString("N");
            var exp = DateTimeOffset.UtcNow.AddHours(1);
            var userId = "oauth:" + login;

            return Task.FromResult<(string accessToken, DateTimeOffset expiresAt, string userId)>((token, exp, userId));
        }

        public Task<bool> RevokeAsync(string accessToken, CancellationToken ct)
        {
            return Task.FromResult(true);
        }

        public Task<(bool ok, string? userId, DateTimeOffset? expiresAt)> IntrospectAsync(
            string accessToken, CancellationToken ct)
        {
            if (accessToken.StartsWith("oauth_"))
            {
                return Task.FromResult<(bool ok, string? userId, DateTimeOffset? expiresAt)>(
                    (true, "oauth:user", DateTimeOffset.UtcNow.AddMinutes(30))
                );
            }

            return Task.FromResult<(bool ok, string? userId, DateTimeOffset? expiresAt)>(
                (false, null, null)
            );
        }
    }

    public sealed class LdapLibraryClient
    {
        public Task<string> BindAsync(string dnOrLogin, string password, CancellationToken ct)
        {
            return Task.FromResult("ldap_session_" + Guid.NewGuid().ToString("N"));
        }

        public Task UnbindAsync(string sessionId, CancellationToken ct) => Task.CompletedTask;

        public Task<bool> IsSessionAliveAsync(string sessionId, CancellationToken ct)
        {
            return Task.FromResult(sessionId.StartsWith("ldap_session_"));
        }

        public Task<string?> GetUserIdBySessionAsync(string sessionId, CancellationToken ct)
        {
            return Task.FromResult<string?>("ldap:user");
        }
    }

    public sealed class SamlToolkitClient
    {
        public Task<(string assertionId, DateTimeOffset notOnOrAfter, string nameId)> ConsumeAssertionAsync(
            string samlAssertion, CancellationToken ct)
        {
            if (string.IsNullOrWhiteSpace(samlAssertion))
                throw new InvalidOperationException("SAML assertion is empty");

            var id = "saml_assert_" + Guid.NewGuid().ToString("N");
            var exp = DateTimeOffset.UtcNow.AddMinutes(20);
            var nameId = "saml:nameid";

            return Task.FromResult<(string assertionId, DateTimeOffset notOnOrAfter, string nameId)>((id, exp, nameId));
        }

        public Task InvalidateAsync(string assertionId, CancellationToken ct) => Task.CompletedTask;

        public Task<(bool ok, string? nameId, DateTimeOffset? exp)> ValidateAssertionIdAsync(
            string assertionId, CancellationToken ct)
        {
            if (assertionId.StartsWith("saml_assert_"))
            {
                return Task.FromResult<(bool ok, string? nameId, DateTimeOffset? exp)>(
                    (true, "saml:nameid", DateTimeOffset.UtcNow.AddMinutes(10))
                );
            }

            return Task.FromResult<(bool ok, string? nameId, DateTimeOffset? exp)>(
                (false, null, null)
            );
        }
    }


    public sealed class OAuthAdapter : IAuthProvider
    {
        private readonly OAuthSdkClient _client;
        public OAuthAdapter(OAuthSdkClient client) => _client = client;

        public async Task<AuthResult> LoginAsync(LoginRequest request, CancellationToken ct = default)
        {
            try
            {
                var (token, _, userId) = await _client.SignInAsync(request.Username, request.Secret, ct);
                return new AuthResult(true, token, null, userId, null);
            }
            catch (Exception ex)
            {
                return new AuthResult(false, null, null, null, $"OAuth login failed: {ex.Message}");
            }
        }

        public async Task LogoutAsync(LogoutRequest request, CancellationToken ct = default)
        {
            await _client.RevokeAsync(request.SessionIdOrToken, ct);
        }

        public async Task<TokenValidationResult> ValidateTokenAsync(TokenValidationRequest request, CancellationToken ct = default)
        {
            var (ok, userId, exp) = await _client.IntrospectAsync(request.Token, ct);
            return ok
                ? new TokenValidationResult(true, userId, exp, null)
                : new TokenValidationResult(false, null, null, "OAuth token is invalid");
        }
    }

    public sealed class LdapAdapter : IAuthProvider
    {
        private readonly LdapLibraryClient _client;
        public LdapAdapter(LdapLibraryClient client) => _client = client;

        public async Task<AuthResult> LoginAsync(LoginRequest request, CancellationToken ct = default)
        {
            try
            {
                var sessionId = await _client.BindAsync(request.Username, request.Secret, ct);
                var userId = await _client.GetUserIdBySessionAsync(sessionId, ct);

                return new AuthResult(true, null, sessionId, userId, null);
            }
            catch (Exception ex)
            {
                return new AuthResult(false, null, null, null, $"LDAP login failed: {ex.Message}");
            }
        }

        public async Task LogoutAsync(LogoutRequest request, CancellationToken ct = default)
        {
            await _client.UnbindAsync(request.SessionIdOrToken, ct);
        }

        public async Task<TokenValidationResult> ValidateTokenAsync(TokenValidationRequest request, CancellationToken ct = default)
        {
            var alive = await _client.IsSessionAliveAsync(request.Token, ct);
            if (!alive)
                return new TokenValidationResult(false, null, null, "LDAP session is not alive");

            var userId = await _client.GetUserIdBySessionAsync(request.Token, ct);
            return new TokenValidationResult(true, userId, null, null);
        }
    }

    public sealed class SamlAdapter : IAuthProvider
    {
        private readonly SamlToolkitClient _client;
        public SamlAdapter(SamlToolkitClient client) => _client = client;

        public async Task<AuthResult> LoginAsync(LoginRequest request, CancellationToken ct = default)
        {
            try
            {
                var (assertionId, _, nameId) = await _client.ConsumeAssertionAsync(request.Secret, ct);

                return new AuthResult(true, assertionId, null, nameId, null);
            }
            catch (Exception ex)
            {
                return new AuthResult(false, null, null, null, $"SAML login failed: {ex.Message}");
            }
        }

        public async Task LogoutAsync(LogoutRequest request, CancellationToken ct = default)
        {
            await _client.InvalidateAsync(request.SessionIdOrToken, ct);
        }

        public async Task<TokenValidationResult> ValidateTokenAsync(TokenValidationRequest request, CancellationToken ct = default)
        {
            var (ok, nameId, exp) = await _client.ValidateAssertionIdAsync(request.Token, ct);
            return ok
                ? new TokenValidationResult(true, nameId, exp, null)
                : new TokenValidationResult(false, null, null, "SAML assertion is invalid");
        }
    }

    public enum AuthProviderType { OAuth, LDAP, SAML }

    public interface IAuthProviderFactory
    {
        IAuthProvider Create(AuthProviderType type);
    }

    public sealed class AuthProviderFactory : IAuthProviderFactory
    {
        private readonly OAuthSdkClient _oauth;
        private readonly LdapLibraryClient _ldap;
        private readonly SamlToolkitClient _saml;

        public AuthProviderFactory(OAuthSdkClient oauth, LdapLibraryClient ldap, SamlToolkitClient saml)
        {
            _oauth = oauth;
            _ldap = ldap;
            _saml = saml;
        }

        public IAuthProvider Create(AuthProviderType type) => type switch
        {
            AuthProviderType.OAuth => new OAuthAdapter(_oauth),
            AuthProviderType.LDAP => new LdapAdapter(_ldap),
            AuthProviderType.SAML => new SamlAdapter(_saml),
            _ => throw new ArgumentOutOfRangeException(nameof(type), type, "Unknown provider type")
        };
    }

    public sealed class AuthService
    {
        private readonly IAuthProvider _provider;
        public AuthService(IAuthProvider provider) => _provider = provider;

        public Task<AuthResult> LoginAsync(string username, string secret, CancellationToken ct = default)
            => _provider.LoginAsync(new LoginRequest(username, secret), ct);

        public Task LogoutAsync(string sessionIdOrToken, CancellationToken ct = default)
            => _provider.LogoutAsync(new LogoutRequest(sessionIdOrToken), ct);

        public Task<TokenValidationResult> ValidateTokenAsync(string tokenOrSessionId, CancellationToken ct = default)
            => _provider.ValidateTokenAsync(new TokenValidationRequest(tokenOrSessionId), ct);
    }

    internal class Program
    {
        static async Task Main(string[] args)
        {
            Console.WriteLine("=== Auth Integration (Adapter Pattern) ===");

            var factory = new AuthProviderFactory(
                new OAuthSdkClient(),
                new LdapLibraryClient(),
                new SamlToolkitClient()
            );

            var providerType = AuthProviderType.OAuth;

            var provider = factory.Create(providerType);
            var service = new AuthService(provider);

            var login = await service.LoginAsync("alen", "password_or_assertion");
            Console.WriteLine($"Login success: {login.Success}");
            Console.WriteLine($"Token: {login.Token}");
            Console.WriteLine($"SessionId: {login.SessionId}");
            Console.WriteLine($"UserId: {login.ProviderUserId}");
            Console.WriteLine($"Error: {login.ErrorMessage}");

            var tokenOrSession = login.Token ?? login.SessionId ?? "";
            var check = await service.ValidateTokenAsync(tokenOrSession);

            Console.WriteLine();
            Console.WriteLine($"Validate: {check.IsValid}");
            Console.WriteLine($"UserId: {check.ProviderUserId}");
            Console.WriteLine($"ExpiresAt: {check.ExpiresAt}");
            Console.WriteLine($"Error: {check.ErrorMessage}");

            await service.LogoutAsync(tokenOrSession);
            Console.WriteLine();
            Console.WriteLine("Logout done.");
        }
    }
}
