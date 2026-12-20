// Intentionally references a typo'd env var (REDIS_URLL instead of REDIS_URL)
export function getServerConfig() {
  const jwtSecret = process.env.JWT_SECRET ?? "";
  const redisUrl = process.env.REDIS_URLL ?? "";

  return {
    jwtSecret,
    redisUrl,
  };
}
