using System.Threading;
using System.Threading.Tasks;

public sealed class AuthService
{
    private readonly IUserCredentialStore _userRepository;
    private readonly IPasswordHasher _passwordHasher;

    public AuthService(IUserCredentialStore userRepository, IPasswordHasher passwordHasher)
    {
        _userRepository = userRepository;
        _passwordHasher = passwordHasher;
    }

    public async Task<UserRecord?> AuthenticateUserAsync(
        string username,
        string plainTextPassword,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(plainTextPassword) || InputValidation.ContainsMaliciousPattern(plainTextPassword))
        {
            return null;
        }

        var loginRecord = await _userRepository.GetLoginCredentialByUsernameAsync(username, cancellationToken);
        if (loginRecord is null)
        {
            return null;
        }

        var isPasswordValid = _passwordHasher.VerifyPassword(plainTextPassword, loginRecord.PasswordHash);
        if (!isPasswordValid)
        {
            return null;
        }

        return new UserRecord(loginRecord.UserId, loginRecord.Username, loginRecord.Email);
    }
}
