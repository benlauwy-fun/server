using Bit.Core.Entities;

namespace Bit.Core.Auth.UserFeatures.UserEmail;

/// <summary>
/// Changes a member's email on behalf of an organization admin in two steps, so the admin alone cannot move an
/// account onto an address. The account email only changes when the member, signed in as themselves, redeems the
/// token that was mailed to the new address.
/// </summary>
public interface IOrganizationUserEmailChangeCommand
{
    /// <summary>
    /// Validates <paramref name="newEmail"/> and mails a confirmation link to it. Does not change the account.
    /// Callers must already have authorized the admin to manage <paramref name="user"/> in the organization.
    /// </summary>
    /// <exception cref="Bit.Core.Exceptions.BadRequestException">The new email is not allowed or already in use.</exception>
    Task RequestAsync(User user, Guid organizationId, string newEmail);

    /// <summary>
    /// Applies a pending admin email change for the signed-in <paramref name="user"/>.
    /// </summary>
    /// <exception cref="Bit.Core.Exceptions.BadRequestException">The token is invalid or the change is no longer allowed.</exception>
    Task ConfirmAsync(User user, string token);
}
