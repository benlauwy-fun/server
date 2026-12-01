using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Bit.Api.IntegrationTest.Factories;
using Bit.Api.IntegrationTest.Helpers;
using Bit.Core;
using Bit.Core.AdminConsole.AbilitiesCache;
using Bit.Core.Entities;
using Bit.Core.Enums;
using Bit.Core.Models.Data;
using Bit.Core.Repositories;
using Bit.Core.Utilities;
using Bit.Core.Vault.Entities;
using Bit.Core.Vault.Enums;
using Bit.Core.Vault.Repositories;
using Bit.Pam.Entities;
using Bit.Pam.Enums;
using Bit.Pam.Repositories;
using NSubstitute;
using Xunit;

namespace Bit.Services.Pam.IntegrationTest;

/// <summary>
/// Rotation hands the full cipher to an access connector, so a rotation manager needs a lease on a leasing-gated
/// cipher before attaching it to rotation, as for any other write.
/// </summary>
public class RotationLeaseGateTests(ApiApplicationFactory factory)
    : AccessRuleIntegrationTestBase(factory, "pam-rotation-lease")
{
    private const string EncryptedSample =
        "2.AOs41Hd8OQiCPXjyJKCiDA==|O6OHgt2U2hJGBSNGnimJmg==|iD33s8B69C8JhYYhSa4V1tArjvLr8eEaGqOV7BRo5Jk=";

    private Guid _gatingCollectionId;
    private Cipher _gatedCipher = null!;
    private string _managerEmail = null!;
    private Guid _managerId;

    private string ConfigsUrl => $"organizations/{Organization.Id}/access-connectors/rotation/configs";

    public override async Task InitializeAsync()
    {
        await base.InitializeAsync();
        FeatureService.IsEnabled(FeatureFlagKeys.PamAccessConnector).Returns(true);

        Organization.UsePam = true;
        await Factory.GetService<IOrganizationRepository>().UpsertAsync(Organization);
        await Factory.GetService<IOrganizationAbilityCacheService>()
            .UpsertOrganizationAbilityAsync(Organization, CancellationToken.None);

        OrganizationUser membership;
        (_managerEmail, membership) = await OrganizationTestHelpers.CreateNewUserWithAccountAsync(Factory,
            Organization.Id, OrganizationUserType.Custom, new Permissions { ManageRotation = true });
        _managerId = membership.UserId!.Value;
        // A lease releases only to a member holding a PAM seat; the claim is read at login.
        membership.AccessPam = true;
        await Factory.GetService<IOrganizationUserRepository>().ReplaceAsync(membership);

        var gating = await OrganizationTestHelpers.CreateCollectionAsync(Factory, Organization.Id, "Gated",
            users: [new CollectionAccessSelection { Id = membership.Id, ReadOnly = false, HidePasswords = false, Manage = true }]);
        _gatingCollectionId = gating.Id;
        _gatedCipher = new Cipher { Type = CipherType.Login, OrganizationId = Organization.Id, Data = "{}" };
        await Factory.GetService<ICipherRepository>().CreateAsync(_gatedCipher, [gating.Id]);

        await LoginHelper.LoginAsync(OwnerEmail);
        var rule = await Client.PostAsJsonAsync(AccessRulesUrl, new
        {
            name = "Production database",
            enabled = true,
            conditions = JsonNode.Parse("""[{"kind":"human_approval","approverCount":1}]"""),
            collections = new[] { gating.Id },
        });
        rule.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task CreateConfig_ForAGatedCipherWithoutALease_ReturnsNotFoundAndStoresNothing()
    {
        await LoginHelper.LoginAsync(_managerEmail);
        var targetSystemId = await CreateTargetSystemAsync();

        var response = await PostConfigAsync(targetSystemId);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Null(await Factory.GetService<IPamRotationConfigRepository>().GetByCipherIdAsync(_gatedCipher.Id));
    }

    [Fact]
    public async Task CreateConfig_ForAGatedCipherWithAnActiveLease_CreatesTheConfig()
    {
        await CreateActiveLeaseAsync();
        await LoginHelper.LoginAsync(_managerEmail);
        var targetSystemId = await CreateTargetSystemAsync();

        var response = await PostConfigAsync(targetSystemId);

        response.EnsureSuccessStatusCode();
        Assert.NotNull(await Factory.GetService<IPamRotationConfigRepository>().GetByCipherIdAsync(_gatedCipher.Id));
    }

    private async Task<Guid> CreateTargetSystemAsync()
    {
        var response = await Client.PostAsJsonAsync(
            $"organizations/{Organization.Id}/access-connectors/rotation/target-systems",
            new { name = "ssh-target", method = PamTargetSystemMethod.Automatic });
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonObject>();
        return body!["id"]!.GetValue<Guid>();
    }

    private Task<HttpResponseMessage> PostConfigAsync(Guid targetSystemId) =>
        Client.PostAsJsonAsync(ConfigsUrl, new
        {
            cipherId = _gatedCipher.Id,
            targetSystemId,
            sealedData = EncryptedSample,
            wrappedKey = EncryptedSample,
            rotateOnAccessEnd = false,
        });

    private async Task CreateActiveLeaseAsync()
    {
        var now = DateTime.UtcNow;
        var approved = await Factory.GetService<IAccessRequestRepository>().CreateAsync(new AccessRequest
        {
            OrganizationId = Organization.Id,
            CollectionId = _gatingCollectionId,
            CipherId = _gatedCipher.Id,
            RequesterId = _managerId,
            NotBefore = now.AddMinutes(-5),
            NotAfter = now.AddHours(1),
            Reason = "rotation",
            Action = AccessRequestAction.Approved,
            CreationDate = now,
            ActionDate = now,
        });

        var lease = new AccessLease
        {
            Id = CoreHelpers.GenerateComb(),
            AccessRequestId = approved.Id,
            OrganizationId = approved.OrganizationId,
            CollectionId = approved.CollectionId,
            CipherId = approved.CipherId,
            RequesterId = approved.RequesterId,
            Action = AccessLeaseAction.None,
            NotBefore = approved.NotBefore,
            NotAfter = approved.NotAfter,
            CreationDate = now,
        };
        Assert.Equal(AccessLeaseMintOutcome.Minted,
            await Factory.GetService<IAccessLeaseRepository>().CreateFromApprovedRequestAsync(lease, now, false));
    }
}
