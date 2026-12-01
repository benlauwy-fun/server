// FIXME: Update this file to be null safe and then delete the line below
#nullable disable

using System.Security.Cryptography.X509Certificates;

namespace Bit.Sso.Models;

public class SamlEnvironment
{
    /// <summary>
    /// Signs outbound SAML messages. This is the Identity Server token-signing certificate, so it must never decrypt.
    /// </summary>
    public X509Certificate2 SpSigningCertificate { get; set; }
    /// <summary>
    /// Decrypts inbound SAML assertions. Never the same key as <see cref="SpSigningCertificate"/>.
    /// </summary>
    public X509Certificate2 SpDecryptionCertificate { get; set; }
}
