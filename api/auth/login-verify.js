import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import { RP_ID, ORIGIN, sign, verify, cookies, setCookie, body, json } from '../_lib.js';
export default async function handler(req, res) {
  const c = cookies(req);
  const ch = verify(c.challenge);
  const cred = verify(c.credential);
  if (!ch || ch.kind !== 'login' || !cred) return json(res, 400, { error: 'challenge expired' });
  const response = await body(req);
  const result = await verifyAuthenticationResponse({
    response, expectedChallenge: ch.challenge, expectedOrigin: ORIGIN, expectedRPID: RP_ID,
    credential: { id: cred.id, publicKey: Buffer.from(cred.publicKey, 'base64url'), counter: cred.counter, transports: cred.transports },
  });
  if (!result.verified) return json(res, 400, { error: 'not verified' });
  setCookie(res, 'session', sign({ user: 'tomer' }, 60 * 60 * 24 * 30), 60 * 60 * 24 * 30);
  json(res, 200, { verified: true });
}
