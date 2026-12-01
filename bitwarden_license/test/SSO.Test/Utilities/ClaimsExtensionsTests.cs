using System.Security.Claims;
using Bit.Sso.Utilities;
using Bit.Sso.Utilities.Saml2;

namespace Bit.SSO.Test.Utilities;

public class ClaimsExtensionsTests
{
    [Fact]
    public void GetFirstMatch_OidClaimTypes_MatchOnlyTheExactType()
    {
        var claims = new[]
        {
            new Claim(Saml2ClaimTypes.GivenName, "victim@example.com"),
            new Claim(Saml2ClaimTypes.Email, "user@example.com"),
        };

        Assert.Equal("user@example.com", claims.GetFirstMatch(Saml2ClaimTypes.Email));
        Assert.Equal("user@example.com", claims.Reverse().GetFirstMatch(Saml2ClaimTypes.Email));
    }

    [Fact]
    public void GetFirstMatch_OnlyOtherOidClaimTypes_ReturnsNull()
    {
        var claims = new[]
        {
            new Claim(Saml2ClaimTypes.GivenName, "victim@example.com"),
            new Claim(Saml2ClaimTypes.DisplayName, "victim@example.com"),
        };

        Assert.Null(claims.GetFirstMatch(Saml2ClaimTypes.Email));
    }

    [Theory]
    [InlineData("e-mail")]
    [InlineData("e_mail")]
    [InlineData("e.mail")]
    [InlineData("urn:email")]
    public void GetFirstMatch_PunctuationDifferences_DoNotMatch(string claimType)
    {
        var claims = new[] { new Claim(claimType, "user@example.com") };

        Assert.Null(claims.GetFirstMatch("email"));
    }

    [Fact]
    public void GetFirstMatch_DifferentCase_Matches()
    {
        var claims = new[] { new Claim("Mail", "user@example.com") };

        Assert.Equal("user@example.com", claims.GetFirstMatch("mail"));
    }

    [Fact]
    public void GetFirstMatch_PrecedenceFollowsPossibleNamesOrder()
    {
        var claims = new[]
        {
            new Claim("mail", "mail@example.com"),
            new Claim("email", "email@example.com"),
        };

        Assert.Equal("email@example.com", claims.GetFirstMatch("email", "mail"));
    }

    [Fact]
    public void GetFirstMatch_BlankPossibleNames_DoNotMatchBlankClaimTypes()
    {
        var claims = new[] { new Claim(string.Empty, "user@example.com") };

        Assert.Null(claims.GetFirstMatch(string.Empty, " "));
    }

    [Fact]
    public void GetFirstMatch_NoPossibleNames_ReturnsNull()
    {
        var claims = new[] { new Claim("email", "user@example.com") };

        Assert.Null(claims.GetFirstMatch());
    }
}
