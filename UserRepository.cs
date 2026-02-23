using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;

public sealed record UserRecord(int UserId, string Username, string Email);
public sealed record LoginCredentialRecord(int UserId, string Username, string Email, string PasswordHash);

public interface IUserCredentialStore
{
    Task<LoginCredentialRecord?> GetLoginCredentialByUsernameAsync(
        string username,
        CancellationToken cancellationToken = default);
}

public sealed class UserRepository : IUserCredentialStore
{
    private readonly DbConnection _connection;

    public UserRepository(DbConnection connection)
    {
        _connection = connection ?? throw new ArgumentNullException(nameof(connection));
    }

    public async Task<UserRecord?> GetUserByEmailAsync(string email, CancellationToken cancellationToken = default)
    {
        var sanitizedEmail = InputValidation.SanitizeInput(email);
        if (InputValidation.ContainsMaliciousPattern(sanitizedEmail) || !InputValidation.ValidateEmail(sanitizedEmail))
        {
            return null;
        }

        await EnsureOpenAsync(cancellationToken);

        using var command = _connection.CreateCommand();
        command.CommandText = "SELECT UserID, Username, Email FROM Users WHERE Email = @email LIMIT 1;";
        AddParameter(command, "@email", DbType.String, sanitizedEmail);

        using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new UserRecord(
            reader.GetInt32(0),
            InputValidation.EscapeForHtmlOutput(reader.GetString(1)),
            InputValidation.EscapeForHtmlOutput(reader.GetString(2)));
    }

    public async Task<UserRecord?> ValidateLoginAsync(
        string username,
        string passwordHash,
        CancellationToken cancellationToken = default)
    {
        var sanitizedUsername = InputValidation.SanitizeInput(username);
        if (InputValidation.ContainsMaliciousPattern(sanitizedUsername) || !InputValidation.ValidateUsername(sanitizedUsername))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(passwordHash) || InputValidation.ContainsMaliciousPattern(passwordHash))
        {
            return null;
        }

        await EnsureOpenAsync(cancellationToken);

        using var command = _connection.CreateCommand();
        command.CommandText = @"SELECT UserID, Username, Email
                                FROM Users
                                WHERE Username = @username
                                  AND PasswordHash = @passwordHash
                                LIMIT 1;";

        AddParameter(command, "@username", DbType.String, sanitizedUsername);
        AddParameter(command, "@passwordHash", DbType.String, passwordHash);

        using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new UserRecord(
            reader.GetInt32(0),
            InputValidation.EscapeForHtmlOutput(reader.GetString(1)),
            InputValidation.EscapeForHtmlOutput(reader.GetString(2)));
    }

    public async Task<LoginCredentialRecord?> GetLoginCredentialByUsernameAsync(
        string username,
        CancellationToken cancellationToken = default)
    {
        var sanitizedUsername = InputValidation.SanitizeInput(username);
        if (InputValidation.ContainsMaliciousPattern(sanitizedUsername) || !InputValidation.ValidateUsername(sanitizedUsername))
        {
            return null;
        }

        await EnsureOpenAsync(cancellationToken);

        using var command = _connection.CreateCommand();
        command.CommandText = @"SELECT UserID, Username, Email, PasswordHash
                                FROM Users
                                WHERE Username = @username
                                LIMIT 1;";
        AddParameter(command, "@username", DbType.String, sanitizedUsername);

        using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new LoginCredentialRecord(
            reader.GetInt32(0),
            InputValidation.EscapeForHtmlOutput(reader.GetString(1)),
            InputValidation.EscapeForHtmlOutput(reader.GetString(2)),
            reader.GetString(3));
    }

    public async Task<IReadOnlyList<UserRecord>> SearchUsersByUsernameAsync(
        string searchInput,
        int limit = 25,
        CancellationToken cancellationToken = default)
    {
        var sanitizedSearch = InputValidation.SanitizeInput(searchInput);
        if (InputValidation.ContainsMaliciousPattern(sanitizedSearch))
        {
            return Array.Empty<UserRecord>();
        }

        limit = Math.Clamp(limit, 1, 100);
        var likePattern = $"%{EscapeLikeValue(sanitizedSearch)}%";

        await EnsureOpenAsync(cancellationToken);

        using var command = _connection.CreateCommand();
        command.CommandText = @"SELECT UserID, Username, Email
                                FROM Users
                                WHERE Username LIKE @search ESCAPE '\\'
                                ORDER BY Username
                                LIMIT @limit;";

        AddParameter(command, "@search", DbType.String, likePattern);
        AddParameter(command, "@limit", DbType.Int32, limit);

        using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var users = new List<UserRecord>();
        while (await reader.ReadAsync(cancellationToken))
        {
            users.Add(new UserRecord(
                reader.GetInt32(0),
                InputValidation.EscapeForHtmlOutput(reader.GetString(1)),
                InputValidation.EscapeForHtmlOutput(reader.GetString(2))));
        }

        return users;
    }

    private async Task EnsureOpenAsync(CancellationToken cancellationToken)
    {
        if (_connection.State != ConnectionState.Open)
        {
            await _connection.OpenAsync(cancellationToken);
        }
    }

    private static void AddParameter(DbCommand command, string name, DbType dbType, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.DbType = dbType;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }

    private static string EscapeLikeValue(string value)
    {
        return value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("%", "\\%", StringComparison.Ordinal)
            .Replace("_", "\\_", StringComparison.Ordinal)
            .Replace("[", "\\[", StringComparison.Ordinal);
    }
}
