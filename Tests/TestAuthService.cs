using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;

[TestFixture]
public class TestAuthService
{
    [Test]
    public async Task AuthenticateUserAsync_ValidCredentials_ReturnsUser()
    {
        var hasher = new BcryptPasswordHasher();
        var hash = hasher.HashPassword("StrongPassword!123");
        var store = new FakeCredentialStore(new LoginCredentialRecord(1, "valid_user", "user@example.com", hash));
        var authService = new AuthService(store, hasher);

        var user = await authService.AuthenticateUserAsync("valid_user", "StrongPassword!123");

        Assert.That(user, Is.Not.Null);
        Assert.That(user!.Username, Is.EqualTo("valid_user"));
    }

    [Test]
    public async Task AuthenticateUserAsync_WrongPassword_ReturnsNull()
    {
        var hasher = new BcryptPasswordHasher();
        var hash = hasher.HashPassword("StrongPassword!123");
        var store = new FakeCredentialStore(new LoginCredentialRecord(1, "valid_user", "user@example.com", hash));
        var authService = new AuthService(store, hasher);

        var user = await authService.AuthenticateUserAsync("valid_user", "WrongPassword");

        Assert.That(user, Is.Null);
        Assert.That(store.CallCount, Is.EqualTo(1));
    }

    [Test]
    public async Task AuthenticateUserAsync_UnknownUsername_ReturnsNull()
    {
        var hasher = new BcryptPasswordHasher();
        var hash = hasher.HashPassword("StrongPassword!123");
        var store = new FakeCredentialStore(new LoginCredentialRecord(1, "valid_user", "user@example.com", hash));
        var authService = new AuthService(store, hasher);

        var user = await authService.AuthenticateUserAsync("missing_user", "StrongPassword!123");

        Assert.That(user, Is.Null);
        Assert.That(store.CallCount, Is.EqualTo(1));
    }

    [Test]
    public async Task AuthenticateUserAsync_EmptyPassword_ReturnsNullWithoutQueryingStore()
    {
        var hasher = new BcryptPasswordHasher();
        var store = new FakeCredentialStore(new LoginCredentialRecord(1, "valid_user", "user@example.com", "ignored"));
        var authService = new AuthService(store, hasher);

        var user = await authService.AuthenticateUserAsync("valid_user", "");

        Assert.That(user, Is.Null);
        Assert.That(store.CallCount, Is.EqualTo(0));
    }

    [Test]
    public async Task AuthenticateUserAsync_SqlInjectionUsername_ReturnsNull()
    {
        var hasher = new BcryptPasswordHasher();
        var hash = hasher.HashPassword("StrongPassword!123");
        var store = new FakeCredentialStore(new LoginCredentialRecord(1, "valid_user", "user@example.com", hash));
        var authService = new AuthService(store, hasher);

        var user = await authService.AuthenticateUserAsync("admin' OR 1=1 --", "StrongPassword!123");

        Assert.That(user, Is.Null);
        Assert.That(store.CallCount, Is.EqualTo(1));
    }

    [Test]
    public async Task AuthenticateUserAsync_XssPassword_ReturnsNullWithoutQueryingStore()
    {
        var hasher = new BcryptPasswordHasher();
        var store = new FakeCredentialStore(new LoginCredentialRecord(1, "valid_user", "user@example.com", "ignored"));
        var authService = new AuthService(store, hasher);

        var user = await authService.AuthenticateUserAsync("valid_user", "<script>alert(1)</script>");

        Assert.That(user, Is.Null);
        Assert.That(store.CallCount, Is.EqualTo(0));
    }

    [Test]
    public void HashAndVerifyPassword_UsesSecureHashing()
    {
        var hasher = new BcryptPasswordHasher();

        var hash = hasher.HashPassword("MySecurePass#2026");

        Assert.That(hash, Is.Not.EqualTo("MySecurePass#2026"));
        Assert.That(hasher.VerifyPassword("MySecurePass#2026", hash), Is.True);
        Assert.That(hasher.VerifyPassword("bad-pass", hash), Is.False);
    }

    private sealed class FakeCredentialStore : IUserCredentialStore
    {
        private readonly LoginCredentialRecord? _record;

        public FakeCredentialStore(LoginCredentialRecord? record)
        {
            _record = record;
        }

        public int CallCount { get; private set; }

        public Task<LoginCredentialRecord?> GetLoginCredentialByUsernameAsync(string username, CancellationToken cancellationToken = default)
        {
            CallCount++;
            if (_record is null || _record.Username != username)
            {
                return Task.FromResult<LoginCredentialRecord?>(null);
            }

            return Task.FromResult<LoginCredentialRecord?>(_record);
        }
    }
}
