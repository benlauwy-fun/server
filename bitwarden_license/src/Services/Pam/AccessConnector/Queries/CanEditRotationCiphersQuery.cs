using Bit.Core.AdminConsole.AbilitiesCache;
using Bit.Core.Context;
using Bit.Core.Enums;
using Bit.Core.Exceptions;
using Bit.Core.Pam.Services;
using Bit.Core.Vault.Queries;
using Bit.Core.Vault.Repositories;
using Bit.Services.Pam.AccessConnector.Queries.Interfaces;

namespace Bit.Services.Pam.AccessConnector.Queries;

/// <inheritdoc cref="ICanEditRotationCiphersQuery" />
public class CanEditRotationCiphersQuery : ICanEditRotationCiphersQuery
{
    private readonly ICurrentContext _currentContext;
    private readonly IOrganizationAbilityCacheService _organizationAbilityCacheService;
    private readonly IGetCipherPermissionsForUserQuery _getCipherPermissionsForUserQuery;
    private readonly ICipherRepository _cipherRepository;
    private readonly ICipherLeaseGate _cipherLeaseGate;

    public CanEditRotationCiphersQuery(
        ICurrentContext currentContext,
        IOrganizationAbilityCacheService organizationAbilityCacheService,
        IGetCipherPermissionsForUserQuery getCipherPermissionsForUserQuery,
        ICipherRepository cipherRepository,
        ICipherLeaseGate cipherLeaseGate)
    {
        _currentContext = currentContext;
        _organizationAbilityCacheService = organizationAbilityCacheService;
        _getCipherPermissionsForUserQuery = getCipherPermissionsForUserQuery;
        _cipherRepository = cipherRepository;
        _cipherLeaseGate = cipherLeaseGate;
    }

    public async Task<bool> CanEditAllAsync(Guid organizationId, IEnumerable<Guid> cipherIds)
    {
        var ids = cipherIds.Distinct().ToList();
        if (ids.Count == 0)
        {
            return true;
        }

        var canEditEveryCipher = await CanEditEveryCipherAsync(organizationId);
        if (!canEditEveryCipher)
        {
            var permissions = await _getCipherPermissionsForUserQuery.GetByOrganization(organizationId);
            if (!ids.All(id => permissions.TryGetValue(id, out var p) && p.Edit && p.ViewPassword))
            {
                return false;
            }
        }

        return await CanMutateEveryCipherAsync(organizationId, ids, asAdmin: canEditEveryCipher);
    }

    /// <summary>
    /// The lease gate's write decision for each cipher: a leasing-gated cipher needs the caller's active lease, since
    /// rotation hands the full cipher to an access connector and lets it write the cipher back. A caller granted every
    /// cipher by an organization-wide permission takes the "/admin" decision; a member takes the collection one.
    /// </summary>
    private async Task<bool> CanMutateEveryCipherAsync(Guid organizationId, IEnumerable<Guid> cipherIds, bool asAdmin)
    {
        if (_currentContext.UserId is not { } userId)
        {
            return false;
        }

        foreach (var cipherId in cipherIds)
        {
            var cipher = await _cipherRepository.GetByIdAsync(cipherId);
            // Only this organization's ciphers carry its lease gate. A permanently deleted cipher leaves its rotation
            // config behind with no credential to release, and another organization's cipher is refused by the
            // organization-scoped commands; telling these apart here would reveal whether an ID exists elsewhere.
            // A member never gets here for either: neither is in their permissions.
            if (cipher is null || cipher.OrganizationId != organizationId)
            {
                continue;
            }

            try
            {
                if (asAdmin)
                {
                    await _cipherLeaseGate.EnsureCanMutateAsAdminAsync(userId, cipher);
                }
                else
                {
                    await _cipherLeaseGate.EnsureCanMutateAsync(userId, cipher);
                }
            }
            catch (NotFoundException)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Whether <see cref="IGetCipherPermissionsForUserQuery.GetByOrganization"/> grants Edit and ViewPassword on every
    /// cipher, so the read cannot change the answer. Mirrors its <c>CanEditAllCiphersAsync</c>; the read returns no
    /// ciphers for a disabled organization.
    /// </summary>
    private async Task<bool> CanEditEveryCipherAsync(Guid organizationId)
    {
        var org = _currentContext.GetOrganization(organizationId);
        if (org is null || !_currentContext.UserId.HasValue)
        {
            return false;
        }

        var orgAbility = await _organizationAbilityCacheService.GetOrganizationAbilityAsync(org.Id);
        if (orgAbility is not { Enabled: true })
        {
            return false;
        }

        return org is { Type: OrganizationUserType.Custom, Permissions.EditAnyCollection: true }
               || (orgAbility.AllowAdminAccessToAllCollectionItems
                   && org is { Type: OrganizationUserType.Admin or OrganizationUserType.Owner });
    }
}
