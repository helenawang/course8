// Tests/TestInputValidation.cs
using NUnit.Framework;

[TestFixture]
public class TestInputValidation
{
    [Test]
    public void TestForSQLInjection()
    {
        var isValid = InputValidation.TryValidateUserInput(
            "admin",
            "test@example.com' OR 1=1 --",
            out _,
            out _,
            out var error);

        Assert.That(isValid, Is.False);
        Assert.That(error, Is.EqualTo("Input contains blocked characters or suspicious patterns."));
    }

    [Test]
    public void TestForXSS()
    {
        var isValid = InputValidation.TryValidateUserInput(
            "<script>alert(1)</script>",
            "user@example.com",
            out _,
            out _,
            out var error);

        Assert.That(isValid, Is.False);
        Assert.That(error, Is.EqualTo("Input contains blocked characters or suspicious patterns."));
    }

    [Test]
    public void TestValidInput()
    {
        var isValid = InputValidation.TryValidateUserInput(
            "valid_user",
            "valid.user@example.com",
            out var sanitizedUsername,
            out var sanitizedEmail,
            out var error);

        Assert.That(isValid, Is.True);
        Assert.That(sanitizedUsername, Is.EqualTo("valid_user"));
        Assert.That(sanitizedEmail, Is.EqualTo("valid.user@example.com"));
        Assert.That(error, Is.Empty);
    }
}