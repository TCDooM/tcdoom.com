import { verifyRegistrationResponse } from '@simplewebauthn/server';
import { RP_ID, ORIGIN, sign, verify, cookies, setCookie, body, json } from '../_lib.js';
export default async function handler(req, res) {
  const ch = verify(cookies(req).challenge);
  if (!ch || ch.kind !== 'register') return json(res, 400, { error: 'challenge expired' });
  const response = await body(req);
  const result = await verifyRegistrationResponse({
    response, expectedChallenge: ch.challenge, expectedOrigin: ORIGIN, expectedRPID: RP_ID,
  });
  if (!result.verified) return json(res, 400, { error: 'not verified' });
  const cred = result.registrationInfo.credential;
  const stored = {
    id: cred.id,
    publicKey: Buffer.from(cred.publicKey).toString('base64url'),
    counter: cred.counter,
    transports: cred.transports || response.response.transports || [],
  };
  setCookie(res, 'credential', sign(stored, 60 * 60 * 24 * 365), 60 * 60 * 24 * 365);
  setCookie(res, 'session', sign({ user: 'tomer' }, 60 * 60 * 24 * 30), 60 * 60 * 24 * 30);
  json(res, 200, { verified: true });
}
