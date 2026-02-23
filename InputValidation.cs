using System;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

public static class InputValidation
{
    private static readonly Regex DangerousCharacters = new("[<>\\\"'`;]", RegexOptions.Compiled);
    private static readonly Regex MultiSpace = new("\\s{2,}", RegexOptions.Compiled);
    private static readonly Regex UsernamePattern = new("^[a-zA-Z0-9_]{3,30}$", RegexOptions.Compiled);
    private static readonly Regex EmailPattern = new("^[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}$", RegexOptions.Compiled);
    private static readonly Regex[] BlockedPatterns =
    {
        new("<\\/?script", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new("javascript:", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new("on\\w+\\s*=", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new("(\\bselect\\b|\\binsert\\b|\\bupdate\\b|\\bdelete\\b|\\bdrop\\b|\\bunion\\b|\\bexec\\b)", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new("(\\bor\\b\\s+1\\s*=\\s*1|\\band\\b\\s+1\\s*=\\s*1)", RegexOptions.IgnoreCase | RegexOptions.Compiled)
    };

    public static string SanitizeInput(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        var sanitized = value.Normalize(NormalizationForm.FormKC).Trim();
        sanitized = DangerousCharacters.Replace(sanitized, string.Empty);
        sanitized = sanitized.Replace("--", string.Empty, StringComparison.Ordinal);
        sanitized = MultiSpace.Replace(sanitized, " ");

        return sanitized;
    }

    public static bool ContainsMaliciousPattern(string value)
    {
        foreach (var pattern in BlockedPatterns)
        {
            if (pattern.IsMatch(value))
            {
                return true;
            }
        }

        return false;
    }

    public static bool ValidateUsername(string value)
    {
        return UsernamePattern.IsMatch(value);
    }

    public static bool ValidateEmail(string value)
    {
        return EmailPattern.IsMatch(value);
    }

    public static string EscapeForHtmlOutput(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return WebUtility.HtmlEncode(value);
    }

    public static string SanitizeAndEscapeForHtmlOutput(string? value)
    {
        var sanitized = SanitizeInput(value);
        return EscapeForHtmlOutput(sanitized);
    }

    public static bool TryValidateUserInput(
        string? username,
        string? email,
        out string sanitizedUsername,
        out string sanitizedEmail,
        out string error)
    {
        sanitizedUsername = SanitizeInput(username);
        sanitizedEmail = SanitizeInput(email);
        error = string.Empty;

        if (string.IsNullOrEmpty(sanitizedUsername) || string.IsNullOrEmpty(sanitizedEmail))
        {
            error = "Username and email are required.";
            return false;
        }

        if (ContainsMaliciousPattern(sanitizedUsername) || ContainsMaliciousPattern(sanitizedEmail))
        {
            error = "Input contains blocked characters or suspicious patterns.";
            return false;
        }

        if (!ValidateUsername(sanitizedUsername))
        {
            error = "Username must be 3-30 characters and use letters, numbers, or underscores only.";
            return false;
        }

        if (!ValidateEmail(sanitizedEmail))
        {
            error = "Please enter a valid email address.";
            return false;
        }

        return true;
    }
}