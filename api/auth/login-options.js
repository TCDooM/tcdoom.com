import { generateAuthenticationOptions } from '@simplewebauthn/server';
import { RP_ID, sign, verify, cookies, setCookie, json } from '../_lib.js';
export default async function handler(req, res) {
  const cred = verify(cookies(req).credential);
  if (!cred) return json(res, 400, { error: 'no passkey registered on this device yet' });
  const options = await generateAuthenticationOptions({
    rpID: RP_ID, userVerification: 'preferred',
    allowCredentials: [{ id: cred.id, transports: cred.transports }],
  });
  setCookie(res, 'challenge', sign({ challenge: options.challenge, kind: 'login' }, 300), 300);
  json(res, 200, options);
}
