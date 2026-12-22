import { verify, cookies, json } from '../_lib.js';
export default async function handler(req, res) {
  const session = verify(cookies(req).session);
  json(res, session ? 200 : 401, { user: session?.user || null, hasCredential: !!verify(cookies(req).credential) });
}
