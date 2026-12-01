using Bit.Core.AdminConsole.AbilitiesCache;
using Bit.Core.Context;

namespace Bit.Api.AdminConsole.Authorization;

public static class ScimManagementAuthorizationExtensions
{
    /// <summary>
    /// Returns whether the current user may view, rotate or configure the organization's SCIM key and connection.
    /// </summary>
    /// <remarks>
    /// The SCIM key writes group memberships with no caller identity, so it bypasses the rule that members cannot
    /// add themselves to groups. When admins cannot access all collection items, only owners may hold it.
    /// </remarks>
    public static async Task<bool> CanManageScimAsync(this ICurrentContext currentContext,
        IOrganizationAbilityCacheService organizationAbilityCacheService, Guid organizationId)
    {
        if (!await currentContext.ManageScim(organizationId))
        {
            return false;
        }

        if (await currentContext.OrganizationOwner(organizationId))
        {
            return true;
        }

        var organizationAbility = await organizationAbilityCacheService.GetOrganizationAbilityAsync(organizationId);
        return organizationAbility?.AllowAdminAccessToAllCollectionItems ?? false;
    }
}
