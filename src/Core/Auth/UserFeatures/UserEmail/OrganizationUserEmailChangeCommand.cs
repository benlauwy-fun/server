using System.Net;
using Bit.Core.AdminConsole.Models.Mail.Mailer.MemberEmailChanged;
using Bit.Core.AdminConsole.OrganizationFeatures.OrganizationDomains.Interfaces;
using Bit.Core.AdminConsole.OrganizationFeatures.OrganizationUsers.Interfaces;
using Bit.Core.Auth.Models.Business.Tokenables;
using Bit.Core.Auth.UserFeatures.UserEmail.Mail;
using Bit.Core.Entities;
using Bit.Core.Enums;
using Bit.Core.Exceptions;
using Bit.Core.Platform.Mail.Mailer;
using Bit.Core.Platform.Push;
using Bit.Core.Repositories;
using Bit.Core.Services;
using Bit.Core.Settings;
using Bit.Core.Tokens;
using Bit.Core.Utilities;
using Microsoft.Extensions.Logging;

namespace Bit.Core.Auth.UserFeatures.UserEmail;

public class OrganizationUserEmailChangeCommand(
    IUserRepository userRepository,
    IOrganizationUserRepository organizationUserRepository,
    IOrganizationDomainRepository organizationDomainRepository,
    IOrganizationDomainAllowEmailChangeQuery organizationDomainAllowEmailChangeQuery,
    IGetOrganizationUsersClaimedStatusQuery getOrganizationUsersClaimedStatusQuery,
    IDataProtectorTokenFactory<OrganizationUserEmailChangeTokenable> tokenFactory,
    IChangeEmailCommand changeEmailCommand,
    IPushNotificationService pushNotificationService,
    IEventService eventService,
    IMailer mailer,
    IGlobalSettings globalSettings,
    ILogger<OrganizationUserEmailChangeCommand> logger) : IOrganizationUserEmailChangeCommand
{
    public const string InvalidTokenError = "Invalid or expired email change link.";
    public const string ChangeNoLongerAllowedError = "This email change is no longer allowed.";

    public async Task RequestAsync(User user, Guid organizationId, string newEmail)
    {
        if (user.UsesKeyConnector)
        {
            throw new BadRequestException(ChangeNoLongerAllowedError);
        }

        var organizationUser = await organizationUserRepository.GetByOrganizationAsync(organizationId, user.Id);
        if (organizationUser is null || organizationUser.Status == OrganizationUserStatusType.Revoked)
        {
            throw new BadRequestException(ChangeNoLongerAllowedError);
        }

        await organizationDomainAllowEmailChangeQuery.ValidateAllowedAsync(user, newEmail);

        var existingUser = await userRepository.GetByEmailAsync(newEmail);
        if (existingUser != null && existingUser.Id != user.Id)
        {
            throw new BadRequestException(ChangeEmailCommand.EmailAlreadyInUseError);
        }

        var token = tokenFactory.Protect(new OrganizationUserEmailChangeTokenable(user, organizationId, newEmail));

        await mailer.SendEmail(new OrganizationUserEmailChangeConfirmationMail
        {
            ToEmails = [newEmail],
            View = new OrganizationUserEmailChangeConfirmationView
            {
                NewEmail = newEmail,
                ConfirmUrl = $"{globalSettings.BaseServiceUri.VaultWithHash}/confirm-organization-email-change?token={WebUtility.UrlEncode(token)}"
            }
        });
    }

    public async Task ConfirmAsync(User user, string token)
    {
        if (!tokenFactory.TryUnprotect(token, out var tokenable) || !tokenable.Valid || !tokenable.TokenIsValid(user))
        {
            throw new BadRequestException(InvalidTokenError);
        }

        // The same preconditions the admin request was validated against must still hold when the member confirms.
        if (user.HasMasterPassword() || user.UsesKeyConnector)
        {
            throw new BadRequestException(ChangeNoLongerAllowedError);
        }

        var organizationUser = await organizationUserRepository.GetByOrganizationAsync(tokenable.OrganizationId, user.Id);
        if (organizationUser is null || organizationUser.Status == OrganizationUserStatusType.Revoked)
        {
            throw new BadRequestException(ChangeNoLongerAllowedError);
        }

        var claimedStatus = await getOrganizationUsersClaimedStatusQuery
            .GetUsersOrganizationClaimedStatusAsync(tokenable.OrganizationId, [organizationUser.Id]);
        if (!(claimedStatus.TryGetValue(organizationUser.Id, out var isClaimed) && isClaimed))
        {
            throw new BadRequestException(ChangeNoLongerAllowedError);
        }

        var newDomain = CoreHelpers.GetEmailDomain(tokenable.NewEmail);
        var verifiedDomains = await organizationDomainRepository
            .GetVerifiedDomainsByOrganizationIdsAsync([tokenable.OrganizationId]);
        if (string.IsNullOrWhiteSpace(newDomain) ||
            !verifiedDomains.Any(d => string.Equals(d.DomainName, newDomain, StringComparison.OrdinalIgnoreCase)))
        {
            throw new BadRequestException(ChangeNoLongerAllowedError);
        }

        var previousEmail = user.Email;
        await changeEmailCommand.ChangeEmailAsync(user, tokenable.NewEmail);

        await pushNotificationService.PushSyncSettingsAsync(user.Id);
        await eventService.LogOrganizationUserEventAsync(organizationUser, EventType.OrganizationUser_AdminChangedEmail);
        await TrySendEmailChangedNotificationAsync(previousEmail, tokenable.NewEmail, organizationUser.Id);
    }

    private async Task TrySendEmailChangedNotificationAsync(string previousEmail, string newEmail, Guid organizationUserId)
    {
        try
        {
            await mailer.SendEmail(new MemberEmailChangedNotificationMail
            {
                ToEmails = [previousEmail],
                View = new MemberEmailChangedNotificationView { NewEmail = newEmail }
            });
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to send member email-change notification for organization user {OrganizationUserId}.", organizationUserId);
        }
    }
}
