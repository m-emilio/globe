/**
 * Market executive-summary subscription.
 *
 * There is no separate billing account. Access is a flag on the existing
 * OpenPGP user record in BILLING_KV:
 *   marketReportAccess + marketReportAccessSource ("admin" | "stripe")
 *
 * Admins grant or revoke it from the admin panel. Stripe grants it when a
 * Checkout Session with metadata.globe_product = "market_reports" is paid.
 * That session is created only when the Worker secret STRIPE_REPORTS_PRICE_ID
 * is set to a recurring Stripe Price. See README "Market report subscription".
 */

import {
  getUserById,
  setUserMarketReportAccess,
  type AuthEnv,
} from "./auth";
import { isReportsPriceId } from "./marketCatalog";

const REPORTS_PRICE_KEY = "market:reports:stripe-price-id";

export type ReportsPriceSource = "admin" | "env" | "none";

/** Admin KV value wins. STRIPE_REPORTS_PRICE_ID is only the fallback. */
export async function resolveReportsPriceId(
  env: AuthEnv & { STRIPE_REPORTS_PRICE_ID?: string },
): Promise<{ adminPriceId: string | null; priceId: string | null; source: ReportsPriceSource }> {
  const fromEnv = env.STRIPE_REPORTS_PRICE_ID?.trim() || "";
  const envPrice = isReportsPriceId(fromEnv) ? fromEnv : null;
  let adminPriceId: string | null = null;
  if (env.BILLING_KV) {
    const stored = (await env.BILLING_KV.get(REPORTS_PRICE_KEY))?.trim() || "";
    if (isReportsPriceId(stored)) adminPriceId = stored;
  }
  if (adminPriceId) return { adminPriceId, priceId: adminPriceId, source: "admin" };
  if (envPrice) return { adminPriceId: null, priceId: envPrice, source: "env" };
  return { adminPriceId: null, priceId: null, source: "none" };
}

export async function writeReportsPriceId(env: AuthEnv, priceId: string | null): Promise<void> {
  if (!env.BILLING_KV) throw new Error("kv_missing");
  if (!priceId) {
    await env.BILLING_KV.delete(REPORTS_PRICE_KEY);
    return;
  }
  await env.BILLING_KV.put(REPORTS_PRICE_KEY, priceId);
}

type CheckoutLike = {
  id?: string;
  client_reference_id?: string | null;
  payment_status?: string | null;
  customer?: string | { id?: string | null } | null;
  metadata?: { globe_product?: string } | null;
};

export type ReportSubscriptionEnv = AuthEnv;

function customerKey(customerId: string) {
  return `market:reports:stripe-customer:${customerId}`;
}

function stripeCustomerId(checkout: CheckoutLike): string | null {
  const customer = checkout.customer;
  if (typeof customer === "string" && customer.startsWith("cus_")) return customer;
  if (customer && typeof customer === "object" && typeof customer.id === "string" && customer.id.startsWith("cus_")) {
    return customer.id;
  }
  return null;
}

/** Grant access from a verified Stripe Checkout Session. Does not grant transit. */
export async function grantMarketReportsFromCheckout(
  env: ReportSubscriptionEnv,
  checkout: CheckoutLike,
): Promise<"ignored" | "unpaid" | "granted" | "missing_user"> {
  if (checkout.metadata?.globe_product !== "market_reports") return "ignored";
  const userId = checkout.client_reference_id?.trim() || "";
  if (!/^[a-f0-9]{16,64}$/i.test(userId)) return "ignored";
  if (checkout.payment_status !== "paid") return "unpaid";
  const customerId = stripeCustomerId(checkout);
  const updated = await setUserMarketReportAccess(env, userId, true, "stripe", customerId);
  if (!updated) return "missing_user";
  if (customerId && env.BILLING_KV) {
    await env.BILLING_KV.put(customerKey(customerId), userId.toLowerCase());
  }
  return "granted";
}

/**
 * Drop a Stripe-sourced subscription when Stripe says it ended.
 * An admin grant is left in place.
 */
export async function revokeMarketReportsForStripeCustomer(
  env: ReportSubscriptionEnv,
  customerId: string,
): Promise<boolean> {
  if (!env.BILLING_KV || !customerId.startsWith("cus_")) return false;
  const userId = (await env.BILLING_KV.get(customerKey(customerId)))?.trim().toLowerCase() || "";
  if (!/^[a-f0-9]{16,64}$/.test(userId)) return false;
  const user = await getUserById(env, userId);
  if (!user?.marketReportAccess || user.marketReportAccessSource !== "stripe") return false;
  const updated = await setUserMarketReportAccess(env, userId, false);
  return Boolean(updated);
}
