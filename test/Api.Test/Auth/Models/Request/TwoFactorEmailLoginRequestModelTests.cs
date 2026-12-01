using System.ComponentModel.DataAnnotations;
using Bit.Api.Auth.Models.Request;
using Xunit;

namespace Bit.Api.Test.Auth.Models.Request;

public class TwoFactorEmailLoginRequestModelTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-guid")]
    public void Validate_AccessCodeWithInvalidAuthRequestId_ReturnsAuthRequestIdError(string? authRequestId)
    {
        var model = new TwoFactorEmailLoginRequestModel
        {
            Email = "user@example.com",
            AuthRequestId = authRequestId,
            AuthRequestAccessCode = "access-code",
        };

        var result = model.Validate(new ValidationContext(model)).ToList();

        var error = Assert.Single(result);
        Assert.Equal(nameof(TwoFactorEmailLoginRequestModel.AuthRequestId), error.MemberNames.Single());
    }

    [Fact]
    public void Validate_AccessCodeWithGuidAuthRequestId_ReturnsNoErrors()
    {
        var model = new TwoFactorEmailLoginRequestModel
        {
            Email = "user@example.com",
            AuthRequestId = Guid.NewGuid().ToString(),
            AuthRequestAccessCode = "access-code",
        };

        Assert.Empty(model.Validate(new ValidationContext(model)));
    }

    [Fact]
    public void Validate_MasterPasswordWithoutAuthRequestId_ReturnsNoErrors()
    {
        var model = new TwoFactorEmailLoginRequestModel
        {
            Email = "user@example.com",
            MasterPasswordHash = "master-password-hash",
        };

        Assert.Empty(model.Validate(new ValidationContext(model)));
    }
}
