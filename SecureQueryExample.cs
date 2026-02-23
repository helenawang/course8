using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;

public sealed class SecureQueryExample
{
    private readonly UserRepository _userRepository;

    public SecureQueryExample(DbConnection connection)
    {
        _userRepository = new UserRepository(connection);
    }

    public Task<UserRecord?> GetUserByEmailAsync(string email, CancellationToken cancellationToken = default)
    {
        return _userRepository.GetUserByEmailAsync(email, cancellationToken);
    }
}
