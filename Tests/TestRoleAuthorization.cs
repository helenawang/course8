using System;
using NUnit.Framework;

[TestFixture]
public class TestRoleAuthorization
{
    [Test]
    public void AdminUser_CanAccessAdminDashboard()
    {
        var authorization = new RoleAuthorizationService();
        var adminUser = new UserIdentity(1, "alice_admin", UserRole.Admin);

        var canAccess = authorization.CanAccessRoute(adminUser, AppRoutes.AdminDashboard);

        Assert.That(canAccess, Is.True);
    }

    [Test]
    public void RegularUser_CannotAccessAdminDashboard()
    {
        var authorization = new RoleAuthorizationService();
        var regularUser = new UserIdentity(2, "bob_user", UserRole.User);

        var canAccess = authorization.CanAccessRoute(regularUser, AppRoutes.AdminDashboard);

        Assert.That(canAccess, Is.False);
    }

    [Test]
    public void AnonymousUser_CannotAccessAdminDashboard()
    {
        var authorization = new RoleAuthorizationService();

        var canAccess = authorization.CanAccessRoute(null, AppRoutes.AdminDashboard);

        Assert.That(canAccess, Is.False);
    }

    [Test]
    public void AdminDashboardService_ThrowsForRegularUser()
    {
        var authorization = new RoleAuthorizationService();
        var dashboard = new AdminDashboardService(authorization);
        var regularUser = new UserIdentity(2, "bob_user", UserRole.User);

        Assert.Throws<UnauthorizedAccessException>(() => dashboard.GetDashboardData(regularUser));
    }

    [Test]
    public void AdminDashboardService_ReturnsDataForAdmin()
    {
        var authorization = new RoleAuthorizationService();
        var dashboard = new AdminDashboardService(authorization);
        var adminUser = new UserIdentity(1, "alice_admin", UserRole.Admin);

        var result = dashboard.GetDashboardData(adminUser);

        Assert.That(result, Is.EqualTo("Admin dashboard metrics"));
    }

    [Test]
    public void EnsureAuthorized_ThrowsForAnonymousAdminRoute()
    {
        var authorization = new RoleAuthorizationService();

        Assert.Throws<UnauthorizedAccessException>(() => authorization.EnsureAuthorized(null, AppRoutes.AdminDashboard));
    }

    [Test]
    public void EnsureAuthorized_DoesNotThrowForAdminOnAdminRoute()
    {
        var authorization = new RoleAuthorizationService();
        var adminUser = new UserIdentity(1, "alice_admin", UserRole.Admin);

        Assert.DoesNotThrow(() => authorization.EnsureAuthorized(adminUser, AppRoutes.AdminDashboard));
    }

    [Test]
    public void RegularUser_CanAccessNonAdminRoute()
    {
        var authorization = new RoleAuthorizationService();
        var regularUser = new UserIdentity(2, "bob_user", UserRole.User);

        var canAccess = authorization.CanAccessRoute(regularUser, AppRoutes.Profile);

        Assert.That(canAccess, Is.True);
    }

    [Test]
    public void AnonymousUser_CannotAccessNonAdminRoute()
    {
        var authorization = new RoleAuthorizationService();

        var canAccess = authorization.CanAccessRoute(null, AppRoutes.Profile);

        Assert.That(canAccess, Is.False);
    }
}
