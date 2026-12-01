using Bit.Core.AdminConsole.Entities;
using Bit.Core.AdminConsole.OrganizationFeatures.Organizations.Interfaces;
using Bit.Core.Billing.Commands;
using Bit.Core.Billing.Constants;
using Bit.Core.Billing.Extensions;
using Bit.Core.Billing.Services;
using Bit.Core.Billing.Subscriptions.Models;
using Bit.Core.Billing.Subscriptions.Queries;
using Bit.Core.Entities;
using Bit.Core.Services;
using Microsoft.Extensions.Logging;
using OneOf.Types;
using Stripe;

namespace Bit.Core.Billing.Subscriptions.Commands;

using static StripeConstants;

public interface IRestartSubscriptionCommand
{
    Task<BillingCommandResult<None>> Run(
        ISubscriber subscriber);
}

public class RestartSubscriptionCommand(
    ILogger<RestartSubscriptionCommand> logger,
    IGetOrganizationRestartQuery getOrganizationRestartQuery,
    IReplaceOrganizationAndUpdateCacheCommand replaceOrganizationAndUpdateCacheCommand,
    IBraintreeService braintreeService,
    IStripeAdapter stripeAdapter,
    ISubscriberService subscriberService) : BaseBillingCommand<RestartSubscriptionCommand>(logger), IRestartSubscriptionCommand
{
    public Task<BillingCommandResult<None>> Run(
        ISubscriber subscriber) => HandleAsync<None>(async () =>
    {
        var existingSubscription = await subscriberService.GetSubscription(subscriber);

        if (existingSubscription is not { Status: SubscriptionStatus.Canceled or SubscriptionStatus.IncompleteExpired })
        {
            return new BadRequest("Cannot restart a subscription that has not ended.");
        }

        await RestartSubscriptionAsync(subscriber, existingSubscription);

        return new None();
    });

    private Task RestartSubscriptionAsync(
        ISubscriber subscriber,
        Subscription canceledSubscription) => subscriber switch
        {
            Organization organization => RestartOrganizationSubscriptionAsync(organization, canceledSubscription),
            _ => throw new NotSupportedException("Only organization subscriptions can be restarted")
        };

    private async Task RestartOrganizationSubscriptionAsync(
        Organization organization,
        Subscription canceledSubscription)
    {
        var restart = await getOrganizationRestartQuery.Run(organization, canceledSubscription);
        var newPlan = restart.Plan;

        if (newPlan.Type != organization.PlanType)
        {
            organization.PlanType = newPlan.Type;
            organization.Plan = newPlan.Name;
            organization.SelfHost = newPlan.HasSelfHost;
            organization.UsePolicies = newPlan.HasPolicies;
            organization.UseMyItems = newPlan.HasMyItems;
            organization.UseInviteLinks = newPlan.HasInviteLinks;
            organization.UseGroups = newPlan.HasGroups;
            organization.UseDirectory = newPlan.HasDirectory;
            organization.UseEvents = newPlan.HasEvents;
            organization.UseTotp = newPlan.HasTotp;
            organization.Use2fa = newPlan.Has2fa;
            organization.UseApi = newPlan.HasApi;
            organization.UseSso = newPlan.HasSso;
            organization.UseOrganizationDomains = newPlan.HasOrganizationDomains;
            organization.UseKeyConnector = newPlan.HasKeyConnector;
            organization.UseScim = newPlan.HasScim;
            organization.UseResetPassword = newPlan.HasResetPassword;
            organization.UsersGetPremium = newPlan.UsersGetPremium;
            organization.UseCustomPermissions = newPlan.HasCustomPermissions;
            organization.UseRiskInsights = newPlan.HasRiskInsights;
        }

        var items = restart.Items
            .Select(item => new SubscriptionItemOptions { Price = item.PriceId, Quantity = item.Quantity })
            .ToList();

        var options = new SubscriptionCreateOptions
        {
            AutomaticTax = new SubscriptionAutomaticTaxOptions { Enabled = true },
            BillingMode = new SubscriptionBillingModeOptions { Type = StripeConstants.BillingMode.Classic },
            CollectionMethod = CollectionMethod.ChargeAutomatically,
            Customer = canceledSubscription.CustomerId,
            Items = items,
            Metadata = canceledSubscription.Metadata,
            OffSession = true,
            TrialPeriodDays = 0
        };

        var customer = await stripeAdapter.GetCustomerAsync(canceledSubscription.CustomerId);
        var usingPayPal = customer.Metadata?.ContainsKey(MetadataKeys.BraintreeCustomerId) ?? false;

        if (usingPayPal)
        {
            options.PaymentBehavior = PaymentBehavior.DefaultIncomplete;
        }

        var subscription = await stripeAdapter.CreateSubscriptionAsync(options);

        organization.GatewaySubscriptionId = subscription.Id;

        if (usingPayPal && subscription.Status == SubscriptionStatus.Incomplete)
        {
            // Link the new subscription before charging so a failure after payment cannot lead to a second restart.
            organization.Enabled = false;
            organization.RevisionDate = DateTime.UtcNow;
            await replaceOrganizationAndUpdateCacheCommand.RunAsync(organization);

            var invoice = await stripeAdapter.UpdateInvoiceAsync(subscription.LatestInvoiceId,
                new InvoiceUpdateOptions { AutoAdvance = false, Expand = ["customer"] });

            await braintreeService.PayInvoice(new OrganizationId(organization.Id), invoice);

            subscription = await stripeAdapter.GetSubscriptionAsync(subscription.Id);
        }

        organization.Enabled = subscription.Status is SubscriptionStatus.Active or SubscriptionStatus.Trialing;

        if (organization.Enabled)
        {
            organization.ExpirationDate = subscription.GetCurrentPeriodEnd();
        }

        organization.RevisionDate = DateTime.UtcNow;

        await replaceOrganizationAndUpdateCacheCommand.RunAsync(organization);
    }
}
