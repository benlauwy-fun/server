using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Bit.Core.Settings;
using Bit.Sso.Utilities;

namespace Bit.SSO.Test.Utilities;

public class ServiceCollectionExtensionsTests
{
    private const string Password = "test-password";

    [Fact]
    public void GetSamlDecryptionCertificate_NotConfigured_ReturnsNull()
    {
        using var signingCertificate = CreateCertificate(RSA.Create(2048), "CN=Signing");

        Assert.Null(ServiceCollectionExtensions.GetSamlDecryptionCertificate(new GlobalSettings(), signingCertificate));
    }

    [Fact]
    public void GetSamlDecryptionCertificate_DistinctKey_ReturnsTheCertificate()
    {
        using var signingCertificate = CreateCertificate(RSA.Create(2048), "CN=Signing");
        using var decryptionCertificate = CreateCertificate(RSA.Create(2048), "CN=Decryption");
        var path = WritePfx(decryptionCertificate);
        try
        {
            using var certificate = ServiceCollectionExtensions.GetSamlDecryptionCertificate(
                BuildGlobalSettings(path), signingCertificate);

            Assert.Equal(decryptionCertificate.Thumbprint, certificate.Thumbprint);
            Assert.True(certificate.HasPrivateKey);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void GetSamlDecryptionCertificate_SameKeyAsSigningCertificate_Throws()
    {
        // A second certificate over the token-signing key is still a decryption oracle for that key.
        using var key = RSA.Create(2048);
        using var signingCertificate = CreateCertificate(key, "CN=Signing");
        using var decryptionCertificate = CreateCertificate(key, "CN=Decryption");
        var path = WritePfx(decryptionCertificate);
        try
        {
            Assert.Throws<InvalidOperationException>(
                () => ServiceCollectionExtensions.GetSamlDecryptionCertificate(
                    BuildGlobalSettings(path), signingCertificate));
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static GlobalSettings BuildGlobalSettings(string path)
    {
        var globalSettings = new GlobalSettings();
        globalSettings.Sso.SamlDecryptionCertificateLocation = path;
        globalSettings.Sso.SamlDecryptionCertificatePassword = Password;
        return globalSettings;
    }

    private static X509Certificate2 CreateCertificate(RSA key, string subject)
    {
        var now = DateTimeOffset.UtcNow;
        return new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(now, now.AddDays(365));
    }

    private static string WritePfx(X509Certificate2 certificate)
    {
        var path = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx");
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, Password));
        return path;
    }
}
