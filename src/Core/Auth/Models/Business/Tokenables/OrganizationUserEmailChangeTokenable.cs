using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Bit.Core.Entities;
using Bit.Core.Tokens;

namespace Bit.Core.Auth.Models.Business.Tokenables;

/// <summary>
/// Carries an organization admin's request to change a member's email. The member must redeem it while signed in,
/// and only the holder of the new mailbox receives it, so the change needs both the member and the new address.
/// </summary>
public class OrganizationUserEmailChangeTokenable : ExpiringTokenable
{
    public static TimeSpan GetTokenLifetime() => TimeSpan.FromDays(5);

    public const string ClearTextPrefix = "BwOrganizationUserEmailChange_";
    public const string DataProtectorPurpose = "OrganizationUserEmailChangeDataProtector";
    public const string TokenIdentifier = "OrganizationUserEmailChangeToken";

    public string Identifier { get; set; } = TokenIdentifier;
    public Guid UserId { get; set; }
    public Guid OrganizationId { get; set; }
    public string CurrentEmail { get; set; } = string.Empty;
    public string NewEmail { get; set; } = string.Empty;
    public string SecurityStampHash { get; set; } = string.Empty;
    public long? LastEmailChangeTicks { get; set; }

    [JsonConstructor]
    public OrganizationUserEmailChangeTokenable()
    {
        ExpirationDate = DateTime.UtcNow.Add(GetTokenLifetime());
    }

    public OrganizationUserEmailChangeTokenable(User user, Guid organizationId, string newEmail) : this()
    {
        UserId = user.Id;
        OrganizationId = organizationId;
        CurrentEmail = user.Email;
        NewEmail = newEmail;
        SecurityStampHash = HashSecurityStamp(user.SecurityStamp);
        LastEmailChangeTicks = user.LastEmailChangeDate?.Ticks;
    }

    /// <summary>
    /// True when the token was issued for <paramref name="user"/> and the account has not changed email or security
    /// stamp since. Binding to the last email change makes a used link single-use.
    /// </summary>
    public bool TokenIsValid(User user) =>
        UserId == user.Id
        && string.Equals(CurrentEmail, user.Email, StringComparison.InvariantCultureIgnoreCase)
        && string.Equals(SecurityStampHash, HashSecurityStamp(user.SecurityStamp), StringComparison.Ordinal)
        && LastEmailChangeTicks == user.LastEmailChangeDate?.Ticks;

    // The token payload can reach debug logs, so it carries a hash of the stamp rather than the stamp itself.
    private static string HashSecurityStamp(string securityStamp) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(securityStamp ?? string.Empty)));

    protected override bool TokenIsValid() =>
        Identifier == TokenIdentifier
        && UserId != default
        && OrganizationId != default
        && !string.IsNullOrWhiteSpace(CurrentEmail)
        && !string.IsNullOrWhiteSpace(NewEmail)
        && !string.IsNullOrWhiteSpace(SecurityStampHash);
}
