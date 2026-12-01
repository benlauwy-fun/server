using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Bit.Sso.Utilities.Saml2;
using Sustainsys.Saml2.Exceptions;

namespace Bit.SSO.Test.Utilities;

public class Saml2CertificateChainValidatorTests
{
    [Fact]
    public void IsChainValid_CertificateWithIssuerAndCrlUrls_DoesNotDownload()
    {
        using var listener = new RequestCountingListener();
        using var certificate = BuildCertificateWithDownloadUrls(listener.Url);

        var isValid = Saml2CertificateChainValidator.IsChainValid(certificate);

        Assert.False(isValid);
        Assert.Equal(0, listener.ConnectionCount);
    }

    /// <summary>
    /// Control for the test above. The runtime chain builder that Sustainsys.Saml2 uses does
    /// download from the certificate's URLs, so the listener would see that request.
    /// </summary>
    [Fact]
    public void Verify_CertificateWithIssuerAndCrlUrls_DownloadsFromTheCertificateUrls()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var listener = new RequestCountingListener();
        using var certificate = BuildCertificateWithDownloadUrls(listener.Url);

        Assert.False(certificate.Verify());
        Assert.True(listener.ConnectionCount > 0);
    }

    /// <summary>
    /// A leaf issued by a root in the current user's trusted root store validates offline.
    /// Linux only: adding a root on Windows opens a confirmation dialog.
    /// </summary>
    [Fact]
    public void IsChainValid_LeafIssuedByLocallyTrustedRoot_ReturnsTrue()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var listener = new RequestCountingListener();
        using var rootKey = RSA.Create(2048);
        var now = DateTimeOffset.UtcNow;
        var rootRequest = new CertificateRequest(
            $"CN=Saml2CertificateChainValidatorTests root {Guid.NewGuid()}", rootKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        using var publicRoot = X509CertificateLoader.LoadCertificate(root.RawData);
        using var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest(
            "CN=Test IdP signing certificate", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(
            CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([$"{listener.Url}root.crl"]));
        using var leaf = leafRequest.Create(root, now, now.AddDays(7), [5, 6, 7, 8]);

        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(publicRoot);
        try
        {
            Assert.True(Saml2CertificateChainValidator.IsChainValid(leaf));
            Assert.Equal(0, listener.ConnectionCount);
        }
        finally
        {
            store.Remove(publicRoot);
        }
    }

    [Fact]
    public void EnsureChainValid_UntrustedCertificate_ThrowsInvalidSignatureException()
    {
        using var key = RSA.Create(2048);
        var now = DateTimeOffset.UtcNow;
        using var certificate = new CertificateRequest(
                "CN=Untrusted IdP", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(now, now.AddDays(1));

        Assert.Throws<InvalidSignatureException>(
            () => Saml2CertificateChainValidator.EnsureChainValid(certificate));
    }

    /// <summary>
    /// Builds a leaf certificate whose issuer is not in any local store. Its Authority Information
    /// Access and CRL distribution point extensions point at <paramref name="url"/>.
    /// </summary>
    public static X509Certificate2 BuildCertificateWithDownloadUrls(string url)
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

    /// <summary>
    /// A loopback HTTP listener that answers every request with 404 and counts connections.
    /// </summary>
    public sealed class RequestCountingListener : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private int _connectionCount;

        public RequestCountingListener()
        {
            _listener.Start();
            Url = $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/";
            _ = AcceptAsync();
        }

        public string Url { get; }

        public int ConnectionCount => Volatile.Read(ref _connectionCount);

        private async Task AcceptAsync()
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    using var client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    Interlocked.Increment(ref _connectionCount);
                    var stream = client.GetStream();
                    var buffer = new byte[4096];
                    _ = await stream.ReadAsync(buffer, _cts.Token);
                    await stream.WriteAsync(
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(),
                        _cts.Token);
                }
            }
            catch (Exception) when (_cts.IsCancellationRequested)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            _cts.Dispose();
        }
    }
}
