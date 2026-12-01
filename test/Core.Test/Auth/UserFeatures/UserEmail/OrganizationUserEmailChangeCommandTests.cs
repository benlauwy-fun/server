using Bit.Core.AdminConsole.Models.Mail.Mailer.MemberEmailChanged;
using Bit.Core.AdminConsole.OrganizationFeatures.OrganizationUsers.Interfaces;
using Bit.Core.Auth.Models.Business.Tokenables;
using Bit.Core.Auth.UserFeatures.UserEmail;
using Bit.Core.Auth.UserFeatures.UserEmail.Mail;
using Bit.Core.Entities;
using Bit.Core.Enums;
using Bit.Core.Exceptions;
using Bit.Core.Platform.Mail.Mailer;
using Bit.Core.Repositories;
using Bit.Core.Services;
using Bit.Core.Tokens;
using Bit.Test.Common.AutoFixture;
using Bit.Test.Common.AutoFixture.Attributes;
using NSubstitute;
using Xunit;

namespace Bit.Core.Test.Auth.UserFeatures.UserEmail;

[SutProviderCustomize]
public class OrganizationUserEmailChangeCommandTests
{
    private const string _currentEmail = "member@claimed.example.com";
    private const string _newEmail = "renamed@claimed.example.com";
    private const string _token = "protected-token";

    [Theory, BitAutoData]
    public async Task RequestAsync_MailsConfirmationToNewEmail_AndDoesNotChangeAccount(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, OrganizationUser organizationUser,
        Guid organizationId)
    {
        user.Email = _currentEmail;
        ArrangeRequestableMember(sutProvider, user, organizationUser, organizationId);
        sutProvider.GetDependency<IDataProtectorTokenFactory<OrganizationUserEmailChangeTokenable>>()
            .Protect(Arg.Is<OrganizationUserEmailChangeTokenable>(t =>
                t.UserId == user.Id && t.OrganizationId == organizationId
                && t.CurrentEmail == _currentEmail && t.NewEmail == _newEmail))
            .Returns(_token);

        await sutProvider.Sut.RequestAsync(user, organizationId, _newEmail);

        Assert.Equal(_currentEmail, user.Email);
        await sutProvider.GetDependency<IMailer>().Received(1).SendEmail(
            Arg.Is<OrganizationUserEmailChangeConfirmationMail>(mail =>
                mail.ToEmails.Single() == _newEmail && mail.View.ConfirmUrl.Contains(_token)));
        await sutProvider.GetDependency<IChangeEmailCommand>().DidNotReceiveWithAnyArgs()
            .ChangeEmailAsync(default!, default!);
        await sutProvider.GetDependency<IUserRepository>().DidNotReceiveWithAnyArgs().ReplaceAsync(default!);
    }

    [Theory, BitAutoData]
    public async Task RequestAsync_EmailOwnedByAnotherUser_ThrowsAndSendsNothing(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, User otherUser,
        OrganizationUser organizationUser, Guid organizationId)
    {
        ArrangeRequestableMember(sutProvider, user, organizationUser, organizationId);
        sutProvider.GetDependency<IUserRepository>().GetByEmailAsync(_newEmail).Returns(otherUser);

        var ex = await Assert.ThrowsAsync<BadRequestException>(
            () => sutProvider.Sut.RequestAsync(user, organizationId, _newEmail));

        Assert.Equal(ChangeEmailCommand.EmailAlreadyInUseError, ex.Message);
        await sutProvider.GetDependency<IMailer>().DidNotReceiveWithAnyArgs()
            .SendEmail<OrganizationUserEmailChangeConfirmationView>(default!);
    }

    [Theory, BitAutoData]
    public async Task RequestAsync_KeyConnectorUser_ThrowsAndSendsNothing(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, OrganizationUser organizationUser,
        Guid organizationId)
    {
        ArrangeRequestableMember(sutProvider, user, organizationUser, organizationId);
        user.UsesKeyConnector = true;

        var ex = await Assert.ThrowsAsync<BadRequestException>(
            () => sutProvider.Sut.RequestAsync(user, organizationId, _newEmail));

        Assert.Equal(OrganizationUserEmailChangeCommand.ChangeNoLongerAllowedError, ex.Message);
        await sutProvider.GetDependency<IMailer>().DidNotReceiveWithAnyArgs()
            .SendEmail<OrganizationUserEmailChangeConfirmationView>(default!);
    }

    [Theory, BitAutoData]
    public async Task RequestAsync_RevokedMember_ThrowsAndSendsNothing(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, OrganizationUser organizationUser,
        Guid organizationId)
    {
        ArrangeRequestableMember(sutProvider, user, organizationUser, organizationId);
        organizationUser.Status = OrganizationUserStatusType.Revoked;

        var ex = await Assert.ThrowsAsync<BadRequestException>(
            () => sutProvider.Sut.RequestAsync(user, organizationId, _newEmail));

        Assert.Equal(OrganizationUserEmailChangeCommand.ChangeNoLongerAllowedError, ex.Message);
        await sutProvider.GetDependency<IMailer>().DidNotReceiveWithAnyArgs()
            .SendEmail<OrganizationUserEmailChangeConfirmationView>(default!);
    }

    [Theory, BitAutoData]
    public async Task ConfirmAsync_ValidToken_ChangesEmailNotifiesAndLogs(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, OrganizationUser organizationUser,
        Guid organizationId)
    {
        ArrangeConfirmableChange(sutProvider, user, organizationUser, organizationId);

        await sutProvider.Sut.ConfirmAsync(user, _token);

        await sutProvider.GetDependency<IChangeEmailCommand>().Received(1).ChangeEmailAsync(user, _newEmail);
        await sutProvider.GetDependency<IEventService>().Received(1)
            .LogOrganizationUserEventAsync(organizationUser, EventType.OrganizationUser_AdminChangedEmail);
        await sutProvider.GetDependency<IMailer>().Received(1).SendEmail(
            Arg.Is<MemberEmailChangedNotificationMail>(mail =>
                mail.ToEmails.Contains(_currentEmail) && mail.View.NewEmail == _newEmail));
    }

    [Theory, BitAutoData]
    public async Task ConfirmAsync_TokenForAnotherUser_Throws(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, User otherUser,
        OrganizationUser organizationUser, Guid organizationId)
    {
        ArrangeConfirmableChange(sutProvider, otherUser, organizationUser, organizationId);
        user.MasterPassword = null;

        var ex = await Assert.ThrowsAsync<BadRequestException>(() => sutProvider.Sut.ConfirmAsync(user, _token));

        Assert.Equal(OrganizationUserEmailChangeCommand.InvalidTokenError, ex.Message);
        await AssertEmailNotChangedAsync(sutProvider);
    }

    [Theory, BitAutoData]
    public async Task ConfirmAsync_TokenUnreadable_Throws(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user)
    {
        var ex = await Assert.ThrowsAsync<BadRequestException>(() => sutProvider.Sut.ConfirmAsync(user, "garbage"));

        Assert.Equal(OrganizationUserEmailChangeCommand.InvalidTokenError, ex.Message);
        await AssertEmailNotChangedAsync(sutProvider);
    }

    [Theory, BitAutoData]
    public async Task ConfirmAsync_SecurityStampChanged_Throws(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, OrganizationUser organizationUser,
        Guid organizationId)
    {
        ArrangeConfirmableChange(sutProvider, user, organizationUser, organizationId);
        user.SecurityStamp = Guid.NewGuid().ToString();

        var ex = await Assert.ThrowsAsync<BadRequestException>(() => sutProvider.Sut.ConfirmAsync(user, _token));

        Assert.Equal(OrganizationUserEmailChangeCommand.InvalidTokenError, ex.Message);
        await AssertEmailNotChangedAsync(sutProvider);
    }

    [Theory, BitAutoData]
    public async Task ConfirmAsync_ReusedAfterEmailChangedAndChangedBack_Throws(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, OrganizationUser organizationUser,
        Guid organizationId)
    {
        ArrangeConfirmableChange(sutProvider, user, organizationUser, organizationId);
        user.LastEmailChangeDate = DateTime.UtcNow;

        var ex = await Assert.ThrowsAsync<BadRequestException>(() => sutProvider.Sut.ConfirmAsync(user, _token));

        Assert.Equal(OrganizationUserEmailChangeCommand.InvalidTokenError, ex.Message);
        await AssertEmailNotChangedAsync(sutProvider);
    }

    [Theory, BitAutoData]
    public async Task ConfirmAsync_MemberNowHasMasterPassword_Throws(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, OrganizationUser organizationUser,
        Guid organizationId)
    {
        ArrangeConfirmableChange(sutProvider, user, organizationUser, organizationId);
        user.MasterPassword = "hash";

        var ex = await Assert.ThrowsAsync<BadRequestException>(() => sutProvider.Sut.ConfirmAsync(user, _token));

        Assert.Equal(OrganizationUserEmailChangeCommand.ChangeNoLongerAllowedError, ex.Message);
        await AssertEmailNotChangedAsync(sutProvider);
    }

    [Theory, BitAutoData]
    public async Task ConfirmAsync_MemberNoLongerClaimed_Throws(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, OrganizationUser organizationUser,
        Guid organizationId)
    {
        ArrangeConfirmableChange(sutProvider, user, organizationUser, organizationId);
        sutProvider.GetDependency<IGetOrganizationUsersClaimedStatusQuery>()
            .GetUsersOrganizationClaimedStatusAsync(organizationId, Arg.Any<IEnumerable<Guid>>())
            .Returns(new Dictionary<Guid, bool> { [organizationUser.Id] = false });

        var ex = await Assert.ThrowsAsync<BadRequestException>(() => sutProvider.Sut.ConfirmAsync(user, _token));

        Assert.Equal(OrganizationUserEmailChangeCommand.ChangeNoLongerAllowedError, ex.Message);
        await AssertEmailNotChangedAsync(sutProvider);
    }

    [Theory, BitAutoData]
    public async Task ConfirmAsync_NewDomainNoLongerVerified_Throws(
        SutProvider<OrganizationUserEmailChangeCommand> sutProvider, User user, OrganizationUser organizationUser,
        Guid organizationId)
    {
        ArrangeConfirmableChange(sutProvider, user, organizationUser, organizationId);
        sutProvider.GetDependency<IOrganizationDomainRepository>()
            .GetVerifiedDomainsByOrganizationIdsAsync(Arg.Any<IEnumerable<Guid>>())
            .Returns([]);

        var ex = await Assert.ThrowsAsync<BadRequestException>(() => sutProvider.Sut.ConfirmAsync(user, _token));

        Assert.Equal(OrganizationUserEmailChangeCommand.ChangeNoLongerAllowedError, ex.Message);
        await AssertEmailNotChangedAsync(sutProvider);
    }

    private static void ArrangeConfirmableChange(SutProvider<OrganizationUserEmailChangeCommand> sutProvider,
        User tokenUser, OrganizationUser organizationUser, Guid organizationId)
    {
        tokenUser.Email = _currentEmail;
        tokenUser.MasterPassword = null;
        tokenUser.UsesKeyConnector = false;
        tokenUser.SecurityStamp = Guid.NewGuid().ToString();
        var tokenable = new OrganizationUserEmailChangeTokenable(tokenUser, organizationId, _newEmail);

        sutProvider.GetDependency<IDataProtectorTokenFactory<OrganizationUserEmailChangeTokenable>>()
            .TryUnprotect(_token, out Arg.Any<OrganizationUserEmailChangeTokenable>())
            .Returns(call =>
            {
                call[1] = tokenable;
                return true;
            });

        organizationUser.OrganizationId = organizationId;
        organizationUser.UserId = tokenUser.Id;
        organizationUser.Status = OrganizationUserStatusType.Confirmed;
        sutProvider.GetDependency<IOrganizationUserRepository>()
            .GetByOrganizationAsync(organizationId, tokenUser.Id)
            .Returns(organizationUser);
        sutProvider.GetDependency<IGetOrganizationUsersClaimedStatusQuery>()
            .GetUsersOrganizationClaimedStatusAsync(organizationId, Arg.Any<IEnumerable<Guid>>())
            .Returns(new Dictionary<Guid, bool> { [organizationUser.Id] = true });

        // Stored domain casing differs from the email to cover case-sensitive databases.
        var verifiedDomain = new OrganizationDomain { OrganizationId = organizationId, DomainName = "Claimed.Example.com" };
        verifiedDomain.SetVerifiedDate();
        sutProvider.GetDependency<IOrganizationDomainRepository>()
            .GetVerifiedDomainsByOrganizationIdsAsync(Arg.Is<IEnumerable<Guid>>(ids => ids.Contains(organizationId)))
            .Returns([verifiedDomain]);
    }

    private static void ArrangeRequestableMember(SutProvider<OrganizationUserEmailChangeCommand> sutProvider,
        User user, OrganizationUser organizationUser, Guid organizationId)
    {
        user.UsesKeyConnector = false;
        organizationUser.OrganizationId = organizationId;
        organizationUser.UserId = user.Id;
        organizationUser.Status = OrganizationUserStatusType.Confirmed;
        sutProvider.GetDependency<IOrganizationUserRepository>()
            .GetByOrganizationAsync(organizationId, user.Id)
            .Returns(organizationUser);
    }

    private static async Task AssertEmailNotChangedAsync(SutProvider<OrganizationUserEmailChangeCommand> sutProvider)
    {
        await sutProvider.GetDependency<IChangeEmailCommand>().DidNotReceiveWithAnyArgs()
            .ChangeEmailAsync(default!, default!);
        await sutProvider.GetDependency<IEventService>().DidNotReceiveWithAnyArgs()
            .LogOrganizationUserEventAsync(default(OrganizationUser)!, default);
    }
}
