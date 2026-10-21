import { ICE_SERVERS } from "./types";

// Fetch per call: a provider's short-lived credentials must not become a static
// public bundle secret. Authentication/rate limits belong to the configured issuer.
export async function getCallIceConfiguration(): Promise<RTCConfiguration> {
  const endpoint = process.env.NEXT_PUBLIC_CALL_ICE_CONFIG_URL;
  const policy = process.env.NEXT_PUBLIC_CALL_ICE_POLICY || "all";
  if (policy !== "all" && policy !== "relay")
    throw new Error("Invalid call relay policy");
  if (!endpoint) {
    if (policy === "relay")
      throw new Error("Private relay calls are not configured");
    return { iceServers: ICE_SERVERS, iceTransportPolicy: "all" };
  }
  if (!/^\/(?!\/)/.test(endpoint) && !/^https:\/\//.test(endpoint))
    throw new Error(
      "Call credential endpoint must use HTTPS or a same-origin path",
    );
  const response = await fetch(endpoint, {
    cache: "no-store",
    credentials: "same-origin",
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error("Call relay credentials are unavailable");
  const body = await response.text();
  if (body.length > 16384) throw new Error("Invalid call relay configuration");
  const payload = JSON.parse(body);
  if (!payload || typeof payload !== "object")
    throw new Error("Invalid call relay configuration");
  if (
    !Array.isArray(payload.iceServers) ||
    !payload.iceServers.length ||
    payload.iceServers.length > 8
  )
    throw new Error("Invalid call relay configuration");
  if (
    payload.expiresAt !== undefined &&
    (!Number.isFinite(payload.expiresAt) ||
      payload.expiresAt < Date.now() + 60000)
  )
    throw new Error("Call relay credentials have expired");
  let hasRelay = false;
  const iceServers: RTCIceServer[] = payload.iceServers.map(
    (server: { urls?: unknown; username?: unknown; credential?: unknown }) => {
      if (!server || typeof server !== "object")
        throw new Error("Invalid call relay configuration");
      const urls =
        typeof server.urls === "string" ? [server.urls] : server.urls;
      if (
        !Array.isArray(urls) ||
        !urls.length ||
        urls.length > 12 ||
        urls.some(
          (url) =>
            typeof url !== "string" ||
            url.length > 512 ||
            !/^(stun|stuns|turn|turns):[^\s]+$/.test(url),
        )
      )
        throw new Error("Invalid call relay URL");
      const relay = urls.some((url) => /^turns?:/.test(url));
      if (
        relay &&
        (typeof server.username !== "string" ||
          !server.username.length ||
          server.username.length > 1024 ||
          typeof server.credential !== "string" ||
          !server.credential.length ||
          server.credential.length > 2048)
      )
        throw new Error("Call relay credentials are missing");
      hasRelay ||= relay;
      return {
        urls,
        ...(relay
          ? {
              username: server.username as string,
              credential: server.credential as string,
            }
          : {}),
      };
    },
  );
  if (!hasRelay) throw new Error("No call relay was provided");
  return { iceServers, iceTransportPolicy: policy };
}
