import vectors from "./vectors/device-identity-vectors.json";

/** A challenge as every sign-in, reset and recovery gets one, for tests that don't look at the proof. */
export const DEVICE_CHALLENGE = { version: 1, publicKey: vectors.proofs[0].serverPublic };
