import { test, expect, beforeEach, afterEach } from "bun:test";
import { getCallIceConfiguration } from "../lib/voice/ice-config";
const originalFetch = globalThis.fetch;
const originalUrl = process.env.NEXT_PUBLIC_CALL_ICE_CONFIG_URL;
const originalPolicy = process.env.NEXT_PUBLIC_CALL_ICE_POLICY;
beforeEach(() => {
  delete process.env.NEXT_PUBLIC_CALL_ICE_CONFIG_URL;
  delete process.env.NEXT_PUBLIC_CALL_ICE_POLICY;
});
afterEach(() => {
  globalThis.fetch = originalFetch;
  for (const [key, value] of [
    ["NEXT_PUBLIC_CALL_ICE_CONFIG_URL", originalUrl],
    ["NEXT_PUBLIC_CALL_ICE_POLICY", originalPolicy],
  ]) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});
const relay = {
  urls: ["turn:127.0.0.1:3478?transport=udp"],
  username: "expiring-user",
  credential: "temporary-password",
};
test("unconfigured calls retain STUN and do not fetch credentials", async () => {
  globalThis.fetch = () => {
    throw Error("unexpected fetch");
  };
  const config = await getCallIceConfiguration();
  expect(config.iceTransportPolicy).toBe("all");
  expect(config.iceServers.length).toBe(3);
});
test("relay-only without an issuer fails closed", async () => {
  process.env.NEXT_PUBLIC_CALL_ICE_POLICY = "relay";
  await expect(getCallIceConfiguration()).rejects.toThrow("not configured");
});
test("credentials are refreshed per call without caching and relay policy is preserved", async () => {
  process.env.NEXT_PUBLIC_CALL_ICE_CONFIG_URL = "/__qa/ice";
  process.env.NEXT_PUBLIC_CALL_ICE_POLICY = "relay";
  let calls = 0;
  globalThis.fetch = async (url, options) => {
    calls++;
    expect(url).toBe("/__qa/ice");
    expect(options.cache).toBe("no-store");
    expect(options.redirect).toBe("error");
    expect(options.credentials).toBe("same-origin");
    return Response.json({
      iceServers: [relay],
      expiresAt: Date.now() + 120000,
    });
  };
  expect((await getCallIceConfiguration()).iceTransportPolicy).toBe("relay");
  expect((await getCallIceConfiguration()).iceServers[0]).toEqual(relay);
  expect(calls).toBe(2);
});
test("issuer errors never silently downgrade relay privacy to direct calls", async () => {
  process.env.NEXT_PUBLIC_CALL_ICE_CONFIG_URL = "/__qa/ice";
  process.env.NEXT_PUBLIC_CALL_ICE_POLICY = "relay";
  globalThis.fetch = async () => new Response("unavailable", { status: 503 });
  await expect(getCallIceConfiguration()).rejects.toThrow("unavailable");
});
test("expired, unauthenticated, nonrelay and malformed configurations are rejected", async () => {
  process.env.NEXT_PUBLIC_CALL_ICE_CONFIG_URL = "/__qa/ice";
  for (const payload of [
    { iceServers: [relay], expiresAt: Date.now() },
    { iceServers: [{ urls: "turn:host:3478" }] },
    { iceServers: [{ urls: "stun:host:3478" }] },
    { iceServers: [{ ...relay, urls: "https://wrong" }] },
    { iceServers: [] },
  ]) {
    globalThis.fetch = async () => Response.json(payload);
    await expect(getCallIceConfiguration()).rejects.toThrow();
  }
});
test("unsafe endpoint and unknown privacy policies are rejected before fetch", async () => {
  for (const url of ["http://public-host/ice", "//public-host/ice"]) {
    process.env.NEXT_PUBLIC_CALL_ICE_CONFIG_URL = url;
    await expect(getCallIceConfiguration()).rejects.toThrow("HTTPS");
  }
  process.env.NEXT_PUBLIC_CALL_ICE_POLICY = "invalid";
  await expect(getCallIceConfiguration()).rejects.toThrow("policy");
});
