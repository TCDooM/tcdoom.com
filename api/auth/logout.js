import { setCookie, json } from '../_lib.js';
export default async function handler(req, res) {
  setCookie(res, 'session', '', 0);
  json(res, 200, { ok: true });
}
