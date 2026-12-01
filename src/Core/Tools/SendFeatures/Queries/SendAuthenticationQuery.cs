using Bit.Core.Tools.Enums;
using Bit.Core.Tools.Models.Data;
using Bit.Core.Tools.Repositories;
using Bit.Core.Tools.SendFeatures.Queries.Interfaces;

#nullable enable

namespace Bit.Core.Tools.SendFeatures.Queries;

/// <inheritdoc cref="ISendAuthenticationQuery"/>
public class SendAuthenticationQuery : ISendAuthenticationQuery
{
    private static readonly NotAuthenticated NOT_AUTHENTICATED = new NotAuthenticated();
    private static readonly SendInaccessible SEND_INACCESSIBLE = new SendInaccessible();

    private readonly ISendRepository _sendRepository;

    /// <summary>
    /// Instantiates the command
    /// </summary>
    /// <param name="sendRepository">
    /// Retrieves send records
    /// </param>
    /// <exception cref="ArgumentNullException">
    /// Thrown when <paramref name="sendRepository"/> is <see langword="null"/>.
    /// </exception>
    public SendAuthenticationQuery(ISendRepository sendRepository)
    {
        _sendRepository = sendRepository ?? throw new ArgumentNullException(nameof(sendRepository));
    }

    /// <inheritdoc cref="ISendAuthenticationQuery.GetAuthenticationMethod"/>
    public async Task<SendAuthenticationMethod> GetAuthenticationMethod(Guid sendId)
    {
        var send = await _sendRepository.GetByIdAsync(sendId);

        SendAuthenticationMethod method = send switch
        {
            null => SEND_INACCESSIBLE,
            var s when s.Disabled => SEND_INACCESSIBLE,
            var s when s.AccessCount >= s.MaxAccessCount.GetValueOrDefault(int.MaxValue) => SEND_INACCESSIBLE,
            var s when s.ExpirationDate.GetValueOrDefault(DateTime.MaxValue) < DateTime.UtcNow => SEND_INACCESSIBLE,
            var s when s.DeletionDate <= DateTime.UtcNow => SEND_INACCESSIBLE,
            var s when s.AuthType == AuthType.Email => EmailOtpOrInaccessible(s.Emails),
            var s when s.AuthType == AuthType.Password => PasswordOrInaccessible(s.Password),
            // Sends saved before the AuthType column existed: derive the method from the stored credentials.
            var s when s.AuthType is null && !string.IsNullOrWhiteSpace(s.Password) => new ResourcePassword(s.Password),
            var s when s.AuthType is null && !string.IsNullOrWhiteSpace(s.Emails) => EmailOtpOrInaccessible(s.Emails),
            var s when s.AuthType is null or AuthType.None => NOT_AUTHENTICATED,
            _ => SEND_INACCESSIBLE
        };

        return method;
    }

    private static SendAuthenticationMethod PasswordOrInaccessible(string? password)
    {
        return string.IsNullOrWhiteSpace(password) ? SEND_INACCESSIBLE : new ResourcePassword(password);
    }

    private static SendAuthenticationMethod EmailOtpOrInaccessible(string? emails)
    {
        if (string.IsNullOrWhiteSpace(emails))
        {
            return SEND_INACCESSIBLE;
        }
        var list = emails.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return list.Length == 0 ? SEND_INACCESSIBLE : new EmailOtp(list);
    }
}
