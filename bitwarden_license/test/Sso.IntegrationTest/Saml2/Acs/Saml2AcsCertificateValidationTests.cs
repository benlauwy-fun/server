using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Bit.Sso.IntegrationTest.Helpers;
using Sustainsys.Saml2;
using Xunit;

namespace Bit.Sso.IntegrationTest.Saml2.Acs;

/// <summary>
/// The organization turns on certificate validation and supplies an identity provider certificate
/// whose issuer and CRL URLs point at a loopback listener. A signed response posted to the
/// assertion consumer service (ACS) URL must fail certificate validation without the server sending
/// any request to those URLs.
/// </summary>
public class Saml2AcsCertificateValidationTests
{
    [Fact]
    public async Task AcsPost_ValidateCertificatesAndCertificateWithDownloadUrls_FailsWithoutDownloading()
    {
        // Arrange
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var url = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/";
        using var idpCertificate = BuildCertificateWithDownloadUrls(url);
        using var arrangement = await Saml2AcsPostHarness.ArrangeAsync(
            BuildAssertion(), rsa15DeprecationFlag: true, idpCertificate: idpCertificate,
            allowUnsolicitedResponse: true, validateCertificates: true);
        var responseXml = Saml2AcsPostHarness.BuildResponseXml(
            SignAssertion(BuildAssertion(), idpCertificate), includeSuccessStatus: true);

        // Act
        using var response = await Saml2AcsPostHarness.PostAcsAsync(
            arrangement.Client, arrangement.OrganizationId, responseXml, includeSchemeQuery: true);

        // Assert
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Null(response.Headers.Location);
        using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("Sustainsys.Saml2.Exceptions.InvalidSignatureException",
            problem.RootElement.GetProperty("title").GetString());
        Assert.Contains("Saml2CertificateChainValidator.EnsureChainValid",
            problem.RootElement.GetProperty("exception").GetProperty("details").GetString());
        Assert.False(listener.Pending());
    }

    private static X509Certificate2 BuildCertificateWithDownloadUrls(string url)
    {
        using var issuerKey = RSA.Create(2048);
        var now = DateTimeOffset.UtcNow;
        var issuerRequest = new CertificateRequest(
            "CN=Unreachable issuer", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        issuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var issuer = issuerRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));

        using var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest(
            "CN=Test IdP signing certificate", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(
            new X509AuthorityInformationAccessExtension(null, [$"{url}issuer.cer"]));
        leafRequest.CertificateExtensions.Add(
            CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([$"{url}issuer.crl"]));
        using var leaf = leafRequest.Create(issuer, now, now.AddDays(7), [1, 2, 3, 4]);
        return leaf.CopyWithPrivateKey(leafKey);
    }

    private static string BuildAssertion() =>
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_assertion\" " +
        "Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">" +
        $"<saml:Issuer>{Saml2AcsPostHarness.IdpEntityId}</saml:Issuer>" +
        "<saml:Subject>" +
        "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">" +
        "user@test.com</saml:NameID>" +
        "</saml:Subject>" +
        "</saml:Assertion>";

    private static string SignAssertion(string assertionXml, X509Certificate2 signingCertificate)
    {
        var document = XmlHelpers.XmlDocumentFromString(assertionXml);
        document.DocumentElement!.Sign(signingCertificate, includeKeyInfo: false);
        return document.DocumentElement!.OuterXml;
    }
}
