using System.Security.Cryptography.X509Certificates;
using Sustainsys.Saml2.Exceptions;

namespace Bit.Sso.Utilities.Saml2;

/// <summary>
/// Validates the certificate chain of an organization's identity provider signing certificate
/// without any network access.
/// </summary>
/// <remarks>
/// With <c>SPOptions.ValidateCertificates</c> on, Sustainsys.Saml2 calls
/// <see cref="X509Certificate2.Verify"/>. That downloads the issuer certificates and revocation lists
/// from the URLs inside the certificate. The organization supplies the certificate, so those downloads
/// are server-side request forgery. This builds the chain from local stores only and skips revocation.
/// </remarks>
public static class Saml2CertificateChainValidator
{
    public static bool IsChainValid(X509Certificate2 certificate)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        try
        {
            return chain.Build(certificate);
        }
        finally
        {
            foreach (var element in chain.ChainElements)
            {
                if (!ReferenceEquals(element.Certificate, certificate))
                {
                    element.Certificate.Dispose();
                }
            }
        }
    }

    /// <exception cref="InvalidSignatureException">The certificate chain is not valid.</exception>
    public static void EnsureChainValid(X509Certificate2 certificate)
    {
        if (!IsChainValid(certificate))
        {
            throw new InvalidSignatureException(
                "The verification of the identity provider signing certificate failed. Is it expired or not issued by a trusted authority?");
        }
    }
}
