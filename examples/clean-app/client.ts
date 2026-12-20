// Client helper for clean-app
export interface ClientConfig {
  apiKey: string;
  supportEmail: string;
}

export function loadClientConfig(): ClientConfig {
  const apiKey = process.env.API_KEY ?? "";
  const supportEmail = process.env.SUPPORT_EMAIL ?? "";

  if (!apiKey) {
    throw new Error("API_KEY is required");
  }

  return {
    apiKey,
    supportEmail,
  };
}
