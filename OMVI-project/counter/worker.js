// Cloudflare Worker: anonymous daily-open counter by country. Stores NO ids, NO IPs, NO chats.
// Setup: create a KV namespace, bind it as COUNTS, deploy this worker, put its URL in OMVI-Mobile/www/app.js (COUNTER_URL).
// Set a secret named VIEW_KEY to protect the stats page.
const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST,GET,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' };
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (req.method === 'POST') {
      const c = (req.cf && req.cf.country) || 'XX', day = new Date().toISOString().slice(0, 10), k = `${day}:${c}`;
      await env.COUNTS.put(k, String(+(await env.COUNTS.get(k) || 0) + 1));
      return new Response('ok', { headers: cors });
    }
    if (url.searchParams.get('key') !== env.VIEW_KEY) return new Response('no', { status: 403 });
    const out = {}; for (const { name } of (await env.COUNTS.list()).keys) { const [d, c] = name.split(':'); out[d] ??= {}; out[d][c] = +(await env.COUNTS.get(name)); }
    return new Response(JSON.stringify(out, null, 1), { headers: { ...cors, 'Content-Type': 'application/json' } });
  }
};
