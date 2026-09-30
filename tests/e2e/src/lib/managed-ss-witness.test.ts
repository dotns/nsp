import { expect, test } from "bun:test";
import { ssHandshakeObservations, requireCalibratedSsDenial } from "./managed-traffic.ts";

const result = { code: 97, stdout: "", stderr: "curl: (97) connection closed" };
const at = "2026-09-30T18:10:00.123456789Z";
const identity = `${at} WARN nsp::ss: ss tcp handshake failed peer=10.1.2.3:4567 err=invalid client user identity b"secret-identity"`;

test("SS calibration recognizes colored identity rejection without exposing identity material", () => {
  const colored = identity.replace("invalid client user identity", "\u001b[31minvalid client user identity\u001b[0m");
  const observations = ssHandshakeObservations(colored);
  expect(observations).toEqual([{ at, peer: "10.1.2.3:4567", event: "identity_rejected" }]);
  expect(JSON.stringify(observations)).not.toContain("secret-identity");
  expect(() => requireCalibratedSsDenial(result, observations, result, ssHandshakeObservations(identity))).not.toThrow();
});

test("SS calibration cannot turn transport failures, EOF or timeout into authentication denial", () => {
  const calibration = ssHandshakeObservations(identity);
  for (const event of ["ss tcp handshake ended before target address", "ss tcp handshake timed out before target address", "ss tcp tunnel established", "ss outbound connect failed"]) {
    expect(() => requireCalibratedSsDenial(result, ssHandshakeObservations(`${at} DEBUG nsp::ss: ${event} peer=10.1.2.3:4567`), result, calibration)).toThrow();
  }
  expect(() => requireCalibratedSsDenial({ ...result, code: 7 }, calibration, result, calibration)).toThrow();
  expect(() => requireCalibratedSsDenial(result, calibration, { ...result, code: 0 }, calibration)).toThrow();
  expect(() => requireCalibratedSsDenial(result, calibration, result, [])).toThrow();
});

test("SS denial requires the same independently observed authentication category and one peer", () => {
  const calibration = ssHandshakeObservations(identity);
  const decrypt = ssHandshakeObservations(`${at} WARN nsp::ss: ss tcp handshake failed peer=10.1.2.3:4567 err=decrypt header chunk failed`);
  expect(() => requireCalibratedSsDenial(result, decrypt, result, decrypt)).not.toThrow();
  expect(() => requireCalibratedSsDenial(result, decrypt, result, calibration)).toThrow();
  expect(() => requireCalibratedSsDenial(result, [...calibration, ...ssHandshakeObservations(identity.replace(":4567", ":4568"))], result, calibration)).toThrow();
});

test("SS observations require driver context, timestamp and handshake failure for cryptographic rejection", () => {
  expect(ssHandshakeObservations(identity.replace("nsp::ss", "another::service"))).toEqual([]);
  expect(ssHandshakeObservations(identity.replace(at, "not-a-timestamp"))).toEqual([]);
  const unrelated = identity.replace("ss tcp handshake failed", "ss outbound connect failed");
  expect(ssHandshakeObservations(unrelated)[0].event).toBe("outbound_connect_failed");
  const calibrated = ssHandshakeObservations(identity);
  expect(() => requireCalibratedSsDenial({ ...result, code: 0 }, calibrated, result, calibrated)).toThrow();
  expect(() => requireCalibratedSsDenial(result, Array(32).fill(calibrated[0]), result, calibrated)).toThrow();
});

test("SS calibrated TLS EOF requires exactly one server rejection in each independent window", () => {
  const tlsEof = { code: 35, stdout: "", stderr: "curl: (35) TLS connect error: error:0A000126:SSL routines::unexpected eof while reading" };
  const calibration = [{ at: "2026-09-30T17:21:58.511811545Z", peer: "", event: "identity_rejected" }];
  const target = [{ at: "2026-09-30T17:21:58.728213832Z", peer: "", event: "identity_rejected" }];
  expect(() => requireCalibratedSsDenial(tlsEof, target, tlsEof, calibration)).not.toThrow();
  for (const observations of [[], [...target, ...target], [{ ...target[0], event: "handshake_eof" }], [{ ...target[0], event: "handshake_timeout" }], [...target, { ...target[0], event: "tunnel_established" }]]) {
    expect(() => requireCalibratedSsDenial(tlsEof, observations, tlsEof, calibration)).toThrow();
    expect(() => requireCalibratedSsDenial(tlsEof, target, tlsEof, observations)).toThrow();
  }
  expect(() => requireCalibratedSsDenial(tlsEof, target, tlsEof, [{ ...calibration[0], event: "header_authentication_failed" }])).toThrow();
});

test("SS reader captures the driver's peer in assignment and pretty log field formats", () => {
  const pretty = identity.replace("peer=", "peer: ");
  expect(ssHandshakeObservations(pretty)).toEqual(ssHandshakeObservations(identity));
});
