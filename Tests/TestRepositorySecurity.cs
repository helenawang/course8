using System;
using System.Threading.Tasks;
using NUnit.Framework;

[TestFixture]
public class TestRepositorySecurity
{
    [Test]
    public async Task GetUserByEmailAsync_SQLInjectionInput_DoesNotTouchDatabaseAndReturnsNull()
    {
        var repository = new UserRepository(new ThrowingDbConnection());

        var result = await repository.GetUserByEmailAsync("attacker@example.com' OR 1=1 --");

        Assert.That(result, Is.Null);
    }

    [Test]
    public async Task GetLoginCredentialByUsernameAsync_XssInput_DoesNotTouchDatabaseAndReturnsNull()
    {
        var repository = new UserRepository(new ThrowingDbConnection());

        var result = await repository.GetLoginCredentialByUsernameAsync("<script>alert(1)</script>");

        Assert.That(result, Is.Null);
    }

    [Test]
    public async Task SearchUsersByUsernameAsync_SQLKeywordInput_DoesNotTouchDatabaseAndReturnsEmpty()
    {
        var repository = new UserRepository(new ThrowingDbConnection());

        var result = await repository.SearchUsersByUsernameAsync("admin UNION SELECT password FROM Users");

        Assert.That(result, Is.Empty);
    }

    [Test]
    public void ValidateLoginAsync_InjectionHashInput_DoesNotTouchDatabaseAndReturnsNull()
    {
        var repository = new UserRepository(new ThrowingDbConnection());

        Assert.DoesNotThrowAsync(async () =>
        {
            var result = await repository.ValidateLoginAsync("valid_user", "' OR 1=1 --");
            Assert.That(result, Is.Null);
        });
    }
}
