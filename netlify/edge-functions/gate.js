export default async (request, context) => {
  const password = Netlify.env.get('SITE_PASSWORD');
  const dbUrl = Netlify.env.get('SUPABASE_URL');
  const dbKey = Netlify.env.get('SUPABASE_SECRET_KEY');
  if (!password || !dbUrl || !dbKey) return new Response('Site is not set up yet.', { status: 500 });

  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(password + dbKey));
  const token = Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
  const url = new URL(request.url);
  const unlocked = (request.headers.get('cookie') || '').includes('family=' + token);

  if (!unlocked) {
    if (url.pathname === '/api/kv') return new Response('Locked', { status: 401 });
    let wrong = false;
    if (request.method === 'POST') {
      const form = await request.formData();
      if (form.get('password') === password) {
        return new Response(null, { status: 303, headers: {
          Location: '/',
          'Set-Cookie': `family=${token}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`
        }});
      }
      wrong = true;
    }
    return new Response(`<!DOCTYPE html>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Family Tree</title>
<body style="font-family:Georgia,serif;background:#faf7f2;color:#2b2420;text-align:center;padding:80px 20px">
<h1>The Family Tree</h1>
<form method="post">
<input type="password" name="password" placeholder="Password" required style="padding:10px;font-size:16px">
<button style="padding:10px 16px;font-size:16px">Enter</button>
</form>
${wrong ? '<p style="color:#a13d3d">Incorrect password.</p>' : ''}`,
      { status: 401, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
  }

  if (url.pathname !== '/api/kv') return context.next();

  const table = dbUrl + '/rest/v1/kv_store';
  const headers = { apikey: dbKey };
  if (request.method === 'POST') {
    return fetch(table, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json', Prefer: 'resolution=merge-duplicates' },
      body: await request.text()
    });
  }
  const prefix = url.searchParams.get('prefix');
  const query = prefix !== null
    ? '?select=key&key=like.' + encodeURIComponent(prefix + '%')
    : '?select=value&key=eq.' + encodeURIComponent(url.searchParams.get('key'));
  return fetch(table + query, { headers });
};

export const config = { path: '/*' };
