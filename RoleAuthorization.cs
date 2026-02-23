using System;
using System.Collections.Generic;

public enum UserRole
{
    User = 0,
    Admin = 1
}

public sealed record UserIdentity(int UserId, string Username, UserRole Role);

public static class AppRoutes
{
    public const string Home = "/";
    public const string Profile = "/profile";
    public const string AdminDashboard = "/admin/dashboard";
}

public sealed class RoleAuthorizationService
{
    private static readonly IReadOnlyDictionary<string, UserRole> RoutePolicies =
        new Dictionary<string, UserRole>(StringComparer.OrdinalIgnoreCase)
        {
            [AppRoutes.AdminDashboard] = UserRole.Admin,
            ["/admin/users"] = UserRole.Admin,
            ["/admin/settings"] = UserRole.Admin
        };

    public bool CanAccessRoute(UserIdentity? user, string route)
    {
        if (string.IsNullOrWhiteSpace(route))
        {
            return false;
        }

        if (!RoutePolicies.TryGetValue(route.Trim(), out var requiredRole))
        {
            return user is not null;
        }

        if (user is null)
        {
            return false;
        }

        return user.Role >= requiredRole;
    }

    public void EnsureAuthorized(UserIdentity? user, string route)
    {
        if (!CanAccessRoute(user, route))
        {
            throw new UnauthorizedAccessException("You are not authorized to access this resource.");
        }
    }
}

public sealed class AdminDashboardService
{
    private readonly RoleAuthorizationService _authorization;

    public AdminDashboardService(RoleAuthorizationService authorization)
    {
        _authorization = authorization;
    }

    public string GetDashboardData(UserIdentity? user)
    {
        _authorization.EnsureAuthorized(user, AppRoutes.AdminDashboard);
        return "Admin dashboard metrics";
    }
}
