import { generateRegistrationOptions } from '@simplewebauthn/server';
import { RP_ID, sign, setCookie, body, json } from '../_lib.js';
export default async function handler(req, res) {
  const { setupCode } = await body(req);
  if (!process.env.SETUP_CODE || setupCode !== process.env.SETUP_CODE)
    return json(res, 403, { error: 'bad setup code' });
  const options = await generateRegistrationOptions({
    rpName: 'TC Doom', rpID: RP_ID,
    userName: 'tomer', userDisplayName: 'Tomer',
    attestationType: 'none',
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
  });
  setCookie(res, 'challenge', sign({ challenge: options.challenge, kind: 'register' }, 300), 300);
  json(res, 200, options);
}
