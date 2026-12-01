using Bit.Core.AdminConsole.OrganizationFeatures.Collections.Interfaces;
using Bit.Core.Entities;
using Bit.Core.Enums;
using Bit.Core.Exceptions;
using Bit.Core.Repositories;
using Bit.Core.Services;
using Bitwarden.Server.Sdk.Features;
using Microsoft.Extensions.Logging;

namespace Bit.Core.AdminConsole.OrganizationFeatures.Collections;

public class DeleteCollectionCommand : IDeleteCollectionCommand
{
    private readonly ICollectionRepository _collectionRepository;
    private readonly IEventService _eventService;
    private readonly IFeatureService _featureService;
    private readonly ILogger<DeleteCollectionCommand> _logger;

    public DeleteCollectionCommand(
        ICollectionRepository collectionRepository,
        IEventService eventService,
        IFeatureService featureService,
        ILogger<DeleteCollectionCommand> logger)
    {
        _collectionRepository = collectionRepository;
        _eventService = eventService;
        _featureService = featureService;
        _logger = logger;
    }

    public async Task DeleteAsync(Collection collection)
    {
        if (collection.Type == CollectionType.DefaultUserCollection)
        {
            throw new BadRequestException("You cannot delete a collection with the type as DefaultUserCollection.");
        }

        EnsureNoAccessRule([collection]);

        await _collectionRepository.DeleteAsync(collection);

        try
        {
            await _eventService.LogCollectionEventAsync(collection, EventType.Collection_Deleted, DateTime.UtcNow);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log collection deletion event for collection {CollectionId}", collection.Id);
        }
    }

    public async Task DeleteManyAsync(IEnumerable<Guid> collectionIds)
    {
        var ids = collectionIds as Guid[] ?? collectionIds.ToArray();
        var collectionsToDelete = await _collectionRepository.GetManyByManyIdsAsync(ids);
        await this.DeleteManyAsync(collectionsToDelete);
    }

    public async Task DeleteManyAsync(IEnumerable<Collection> collections)
    {
        if (collections.Any(c => c.Type == CollectionType.DefaultUserCollection))
        {
            throw new BadRequestException("You cannot delete collections with the type as DefaultUserCollection.");
        }

        EnsureNoAccessRule(collections);

        await _collectionRepository.DeleteManyAsync(collections.Select(c => c.Id));

        try
        {
            await _eventService.LogCollectionEventsAsync(collections.Select(c => (c, EventType.Collection_Deleted, (DateTime?)DateTime.UtcNow)));
        }
        catch (Exception ex)
        {
            var collectionIds = string.Join(", ", collections.Select(c => c.Id));
            _logger.LogError(ex, "Failed to log collection deletion events for collections: {CollectionIds}", collectionIds);
        }
    }

    /// <summary>
    /// Refuses to delete a collection governed by an access rule. Deleting it would unassign its items, and the lease
    /// gate treats an item in no collection as ungated, so the rule must first be detached through the access rule
    /// endpoints, which require authority over access rules.
    /// </summary>
    private void EnsureNoAccessRule(IEnumerable<Collection> collections)
    {
        if (_featureService.IsEnabled(FeatureFlagKeys.Pam) && collections.Any(c => c.AccessRuleId.HasValue))
        {
            throw new BadRequestException(
                "You cannot delete a collection governed by an access rule. Remove it from the access rule first.");
        }
    }
}
