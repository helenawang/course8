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
        Assert.That(error, Is.Not.Empty);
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
        Assert.That(error, Is.Not.Empty);
    }

    [Test]
    public void TestForXSSInEmailField()
    {
        var isValid = InputValidation.TryValidateUserInput(
            "valid_user",
            "<img src=x onerror=alert(1)>@example.com",
            out _,
            out _,
            out var error);

        Assert.That(isValid, Is.False);
        Assert.That(error, Is.Not.Empty);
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

    [Test]
    public void EscapeForHtmlOutput_EncodesScriptTags()
    {
        const string payload = "<script>alert('xss')</script>";

        var encoded = InputValidation.EscapeForHtmlOutput(payload);

        Assert.That(encoded, Is.EqualTo("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
    }

    [Test]
    public void SanitizeAndEscapeForHtmlOutput_RemovesDangerousCharsThenEncodes()
    {
        const string payload = "  <b>test@example.com</b>  ";

        var safe = InputValidation.SanitizeAndEscapeForHtmlOutput(payload);

        Assert.That(safe, Is.EqualTo("btest@example.com/b"));
    }
}