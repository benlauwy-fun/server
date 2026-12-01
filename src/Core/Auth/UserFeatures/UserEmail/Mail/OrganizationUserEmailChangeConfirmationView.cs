using Bit.Core.Platform.Mail.Mailer;

namespace Bit.Core.Auth.UserFeatures.UserEmail.Mail;

public class OrganizationUserEmailChangeConfirmationView : BaseMailView
{
    public required string NewEmail { get; init; }

    public required string ConfirmUrl { get; init; }
}

public class OrganizationUserEmailChangeConfirmationMail : BaseMail<OrganizationUserEmailChangeConfirmationView>
{
    public override string Subject { get; set; } = "Confirm your new Bitwarden account email";
}
