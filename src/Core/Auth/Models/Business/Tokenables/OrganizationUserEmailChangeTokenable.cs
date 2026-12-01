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
    public string SecurityStamp { get; set; } = string.Empty;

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
        SecurityStamp = user.SecurityStamp;
    }

    /// <summary>
    /// True when the token was issued for <paramref name="user"/> and the account has not changed email or security
    /// stamp since.
    /// </summary>
    public bool TokenIsValid(User user) =>
        UserId == user.Id
        && string.Equals(CurrentEmail, user.Email, StringComparison.InvariantCultureIgnoreCase)
        && string.Equals(SecurityStamp, user.SecurityStamp, StringComparison.Ordinal);

    protected override bool TokenIsValid() =>
        Identifier == TokenIdentifier
        && UserId != default
        && OrganizationId != default
        && !string.IsNullOrWhiteSpace(CurrentEmail)
        && !string.IsNullOrWhiteSpace(NewEmail)
        && !string.IsNullOrWhiteSpace(SecurityStamp);
}
