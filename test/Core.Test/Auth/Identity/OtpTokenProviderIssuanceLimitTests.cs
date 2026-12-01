#nullable enable

using Bit.Core.Auth.Identity.TokenProviders;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Bit.Core.Test.Auth.Identity;

/// <summary>
/// Covers <see cref="OtpTokenProvider{TOptions}.GenerateTokenWithIssuanceLimitAsync"/> against a real in-memory
/// cache, so the issuance count round-trips through the stored entry the same way it does in production.
/// </summary>
public class OtpTokenProviderIssuanceLimitTests
{
    private const string TokenProviderName = "TestProvider";
    private const string Purpose = "TestPurpose";
    private const string UniqueIdentifier = "user-1";
    private const int MaxIssuances = 3;
    private const int MaxFailedAttempts = 5;
    private static readonly TimeSpan _issuanceWindow = TimeSpan.FromHours(1);

    private readonly IDistributedCache _cache =
        new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
    // Starts at the real time, because the in-memory cache rejects an absolute expiry that is already past.
    private readonly FakeTimeProvider _timeProvider = new(DateTimeOffset.UtcNow);
    private readonly OtpTokenProvider<DefaultOtpTokenProviderOptions> _sut;

    public OtpTokenProviderIssuanceLimitTests()
    {
        _sut = new OtpTokenProvider<DefaultOtpTokenProviderOptions>(
            _cache, Options.Create(new DefaultOtpTokenProviderOptions()), _timeProvider);
    }

    [Fact]
    public async Task GenerateTokenWithIssuanceLimitAsync_UnderLimit_IssuesTokens()
    {
        for (var i = 0; i < MaxIssuances; i++)
        {
            Assert.False(string.IsNullOrEmpty(await GenerateAsync()));
        }
    }

    [Fact]
    public async Task GenerateTokenWithIssuanceLimitAsync_LimitReached_ReturnsNullAndKeepsPendingToken()
    {
        string? lastToken = null;
        for (var i = 0; i < MaxIssuances; i++)
        {
            lastToken = await GenerateAsync();
        }

        Assert.Null(await GenerateAsync());
        Assert.True(await _sut.ValidateTokenAsync(lastToken!, TokenProviderName, Purpose, UniqueIdentifier));
    }

    /// <summary>
    /// The attack the limit closes: guessing five times per code and requesting a fresh code to reset the
    /// failure count. Once the issuance limit is reached, no new code is issued, so guessing stops.
    /// </summary>
    [Fact]
    public async Task GenerateTokenWithIssuanceLimitAsync_FailureLimitThenReissue_StopsAtIssuanceLimit()
    {
        for (var i = 0; i < MaxIssuances; i++)
        {
            var token = await GenerateAsync();
            Assert.NotNull(token);
            for (var attempt = 0; attempt < MaxFailedAttempts; attempt++)
            {
                Assert.False(await _sut.ValidateTokenWithFailureLimitAsync(
                    WrongTokenFor(token), TokenProviderName, Purpose, UniqueIdentifier, MaxFailedAttempts));
            }

            Assert.False(await _sut.ValidateTokenWithFailureLimitAsync(
                token, TokenProviderName, Purpose, UniqueIdentifier, MaxFailedAttempts));
        }

        Assert.Null(await GenerateAsync());
    }

    [Fact]
    public async Task GenerateTokenWithIssuanceLimitAsync_WindowElapsed_IssuesAgain()
    {
        for (var i = 0; i < MaxIssuances; i++)
        {
            await GenerateAsync();
        }

        _timeProvider.Advance(_issuanceWindow);

        Assert.NotNull(await GenerateAsync());
    }

    [Fact]
    public async Task GenerateTokenWithIssuanceLimitAsync_LaterIssuances_DoNotExtendWindow()
    {
        await GenerateAsync();
        _timeProvider.Advance(_issuanceWindow - TimeSpan.FromMinutes(1));
        for (var i = 1; i < MaxIssuances; i++)
        {
            await GenerateAsync();
        }

        Assert.Null(await GenerateAsync());

        _timeProvider.Advance(TimeSpan.FromMinutes(1));

        Assert.NotNull(await GenerateAsync());
    }

    [Fact]
    public async Task GenerateTokenWithIssuanceLimitAsync_CountsPerPurposeAndIdentifier()
    {
        for (var i = 0; i < MaxIssuances; i++)
        {
            await GenerateAsync();
        }

        Assert.NotNull(await _sut.GenerateTokenWithIssuanceLimitAsync(
            TokenProviderName, "OtherPurpose", UniqueIdentifier, MaxIssuances, _issuanceWindow));
        Assert.NotNull(await _sut.GenerateTokenWithIssuanceLimitAsync(
            TokenProviderName, Purpose, "user-2", MaxIssuances, _issuanceWindow));
    }

    [Theory]
    [InlineData("", Purpose, UniqueIdentifier)]
    [InlineData(TokenProviderName, "", UniqueIdentifier)]
    [InlineData(TokenProviderName, Purpose, "")]
    public async Task GenerateTokenWithIssuanceLimitAsync_MissingKeyPart_ReturnsNull(
        string tokenProviderName, string purpose, string uniqueIdentifier)
    {
        Assert.Null(await _sut.GenerateTokenWithIssuanceLimitAsync(
            tokenProviderName, purpose, uniqueIdentifier, MaxIssuances, _issuanceWindow));
    }

    [Fact]
    public async Task GenerateTokenWithIssuanceLimitAsync_NonPositiveLimit_Throws()
    {
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => _sut.GenerateTokenWithIssuanceLimitAsync(
            TokenProviderName, Purpose, UniqueIdentifier, 0, _issuanceWindow));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => _sut.GenerateTokenWithIssuanceLimitAsync(
            TokenProviderName, Purpose, UniqueIdentifier, MaxIssuances, TimeSpan.Zero));
    }

    private Task<string?> GenerateAsync() =>
        _sut.GenerateTokenWithIssuanceLimitAsync(
            TokenProviderName, Purpose, UniqueIdentifier, MaxIssuances, _issuanceWindow);

    private static string WrongTokenFor(string token) =>
        new(token.Select(c => c == '0' ? '1' : '0').ToArray());
}
