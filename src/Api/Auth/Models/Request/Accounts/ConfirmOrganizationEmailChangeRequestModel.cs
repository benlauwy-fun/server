using System.ComponentModel.DataAnnotations;

namespace Bit.Api.Auth.Models.Request.Accounts;

public class ConfirmOrganizationEmailChangeRequestModel
{
    [Required]
    public required string Token { get; set; }
}
