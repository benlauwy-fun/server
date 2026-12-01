using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Bit.Api.IntegrationTest.Factories;
using Bit.Api.IntegrationTest.Helpers;
using Bit.Core.AdminConsole.AbilitiesCache;
using Bit.Core.Entities;
using Bit.Core.Enums;
using Bit.Core.Models.Data;
using Bit.Core.Repositories;
using Xunit;

namespace Bit.Services.Pam.IntegrationTest;

/// <summary>
/// Deleting a collection unassigns its items, which the lease gate then treats as ungated, so a collection governed by
/// an access rule cannot be deleted until the rule is detached.
/// </summary>
public class GovernedCollectionDeleteTests(ApiApplicationFactory factory)
    : AccessRuleIntegrationTestBase(factory, "pam-governed-collection-delete")
{
    private Collection _gating = null!;
    private Collection _plain = null!;
    private Guid _ruleId;

    public override async Task InitializeAsync()
    {
        await base.InitializeAsync();

        Organization.UsePam = true;
        await Factory.GetService<IOrganizationRepository>().UpsertAsync(Organization);
        await Factory.GetService<IOrganizationAbilityCacheService>()
            .UpsertOrganizationAbilityAsync(Organization, CancellationToken.None);

        _gating = await OrganizationTestHelpers.CreateCollectionAsync(Factory, Organization.Id, "Gated");
        _plain = await OrganizationTestHelpers.CreateCollectionAsync(Factory, Organization.Id, "Plain");

        await LoginHelper.LoginAsync(OwnerEmail);
        var rule = await Client.PostAsJsonAsync(AccessRulesUrl, RuleBody(_gating.Id));
        rule.EnsureSuccessStatusCode();
        _ruleId = (await rule.Content.ReadFromJsonAsync<JsonObject>())!["id"]!.GetValue<Guid>();
    }

    [Fact]
    public async Task Delete_GovernedCollection_AsCustomUserWithDeleteAnyCollection_IsRefused()
    {
        await LoginAsCollectionDeleterAsync();

        var response = await Client.DeleteAsync($"organizations/{Organization.Id}/collections/{_gating.Id}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.NotNull(await Factory.GetService<ICollectionRepository>().GetByIdAsync(_gating.Id));
    }

    [Fact]
    public async Task DeleteMany_IncludingAGovernedCollection_IsRefused()
    {
        await LoginAsCollectionDeleterAsync();

        var request = new HttpRequestMessage(HttpMethod.Delete, $"organizations/{Organization.Id}/collections")
        {
            Content = JsonContent.Create(new { ids = new[] { _plain.Id, _gating.Id } }),
        };
        var response = await Client.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var collectionRepository = Factory.GetService<ICollectionRepository>();
        Assert.NotNull(await collectionRepository.GetByIdAsync(_gating.Id));
        Assert.NotNull(await collectionRepository.GetByIdAsync(_plain.Id));
    }

    [Fact]
    public async Task Delete_GovernedCollection_AsOwner_IsRefused()
    {
        var response = await Client.DeleteAsync($"organizations/{Organization.Id}/collections/{_gating.Id}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.NotNull(await Factory.GetService<ICollectionRepository>().GetByIdAsync(_gating.Id));
    }

    [Fact]
    public async Task Delete_CollectionDetachedFromItsRule_Succeeds()
    {
        var detach = await Client.PutAsJsonAsync(AccessRuleUrl(_ruleId), RuleBody());
        detach.EnsureSuccessStatusCode();

        var response = await Client.DeleteAsync($"organizations/{Organization.Id}/collections/{_gating.Id}");

        response.EnsureSuccessStatusCode();
        Assert.Null(await Factory.GetService<ICollectionRepository>().GetByIdAsync(_gating.Id));
    }

    [Fact]
    public async Task Delete_PlainCollection_AsCustomUserWithDeleteAnyCollection_Succeeds()
    {
        await LoginAsCollectionDeleterAsync();

        var response = await Client.DeleteAsync($"organizations/{Organization.Id}/collections/{_plain.Id}");

        response.EnsureSuccessStatusCode();
        Assert.Null(await Factory.GetService<ICollectionRepository>().GetByIdAsync(_plain.Id));
    }

    [Fact]
    public async Task PublicApiDelete_GovernedCollection_IsRefused()
    {
        await LoginHelper.LoginWithOrganizationApiKeyAsync(Organization.Id);

        var response = await Client.DeleteAsync($"public/collections/{_gating.Id}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("access rule", await response.Content.ReadAsStringAsync());
        Assert.NotNull(await Factory.GetService<ICollectionRepository>().GetByIdAsync(_gating.Id));
    }

    [Fact]
    public async Task PublicApiDelete_PlainCollection_Succeeds()
    {
        await LoginHelper.LoginWithOrganizationApiKeyAsync(Organization.Id);

        var response = await Client.DeleteAsync($"public/collections/{_plain.Id}");

        response.EnsureSuccessStatusCode();
        Assert.Null(await Factory.GetService<ICollectionRepository>().GetByIdAsync(_plain.Id));
    }

    private async Task LoginAsCollectionDeleterAsync()
    {
        var (email, _) = await OrganizationTestHelpers.CreateNewUserWithAccountAsync(Factory, Organization.Id,
            OrganizationUserType.Custom, new Permissions { DeleteAnyCollection = true, AccessReports = true });
        await LoginHelper.LoginAsync(email);
    }

    private static object RuleBody(params Guid[] collectionIds) => new
    {
        name = "Production database",
        enabled = true,
        conditions = JsonNode.Parse("""[{"kind":"human_approval","approverCount":1}]"""),
        collections = collectionIds,
    };
}
