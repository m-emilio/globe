export const fulfillmentLabels = {
  received: "Order received",
  in_progress: "In progress",
  completed: "Completed",
  canceled: "Canceled",
} as const;

export type FulfillmentStatus = keyof typeof fulfillmentLabels;
export function isFulfillmentStatus(value: unknown): value is FulfillmentStatus {
  return typeof value === "string" && Object.hasOwn(fulfillmentLabels, value);
}

export type MarketOrder = {
  sessionId: string;
  names: string[];
  amountTotal: number | null;
  currency: string | null;
  orderedAt: string;
  fulfillment: FulfillmentStatus;
  updatedAt: string;
  revision: number;
};
