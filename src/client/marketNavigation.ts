const destinations = {
  market: { section: "cart", label: "checkout" },
  "market-templates": { section: "templates", label: "the report templates" },
  "market-orders": { section: "orders", label: "your order history" },
  "market-reports": { section: "executive-reports", label: "market executive summary reports" },
  "market-hardware": { section: "hardware", label: "hardware and services" },
} as const;

export function marketSignInDestination() {
  const url = new URL(window.location.href);
  if (url.pathname !== "/") return null;
  const intent = url.searchParams.get("signin");
  if (!intent || !Object.hasOwn(destinations, intent)) return null;
  const { section, label } = destinations[intent as keyof typeof destinations];
  return { href: "/market#" + section, label };
}
