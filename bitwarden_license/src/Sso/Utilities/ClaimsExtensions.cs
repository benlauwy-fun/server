using System.Security.Claims;

namespace Bit.Sso.Utilities;

public static class ClaimsExtensions
{
    /// <summary>
    /// Returns the value of the first claim whose type equals one of <paramref name="possibleNames"/>.
    /// Names take precedence in the order given, then claims in their order. Claim types are compared in full,
    /// ignoring case only, so distinct types such as <c>urn:oid:2.5.4.42</c> and
    /// <c>urn:oid:0.9.2342.19200300.100.1.3</c> never match each other.
    /// </summary>
    public static string? GetFirstMatch(this IEnumerable<Claim> claims, params string[] possibleNames)
    {
        var claimList = claims as IList<Claim> ?? claims.ToList();

        foreach (var name in possibleNames)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            foreach (var claim in claimList)
            {
                if (string.Equals(claim.Type, name, StringComparison.OrdinalIgnoreCase))
                {
                    return claim.Value;
                }
            }
        }
        return null;
    }
}
