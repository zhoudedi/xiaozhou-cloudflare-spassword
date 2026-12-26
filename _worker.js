// 基于HTML5的增强版密码管理器 - Cloudflare Workers + KV + OAuth + 分页功能 + 密码历史管理
// 二开适配：支持 GitHub OAuth 标准端点（/login/oauth/authorize、/login/oauth/access_token、api.github.com/user）

// 根据 OAUTH_BASE_URL / OAUTH_PROVIDER 解析各 OAuth 端点。
// 上游仅支持形如 {base}/oauth2/authorize 的通用端点；各家实际路径不同，故在此集中适配：
//   - GitHub：/login/oauth/authorize、/login/oauth/access_token、api.github.com/user
//   - Gitee ：/oauth/authorize、/oauth/token、gitee.com/api/v5/user（国内可直连，字段参照 GitHub）
//   - generic：上游默认通用端点
function resolveOAuthEndpoints(env) {
  const base = (env.OAUTH_BASE_URL || '').replace(/\/+$/, '');
  const provider = (env.OAUTH_PROVIDER || '').toLowerCase();
  let hostname = '';
  try { hostname = new URL(base).hostname.toLowerCase(); } catch (e) { hostname = ''; }
  const isGitHub = provider === 'github' || hostname === 'github.com' || hostname.endsWith('.github.com');
  const isGitee = provider === 'gitee' || hostname === 'gitee.com' || hostname.endsWith('.gitee.com');

  if (isGitHub) {
    return {
      provider: 'github',
      authorize: 'https://github.com/login/oauth/authorize',
      token: 'https://github.com/login/oauth/access_token',
      user: 'https://api.github.com/user',
      credentialsInBody: true
    };
  }
  if (isGitee) {
    return {
      provider: 'gitee',
      authorize: 'https://gitee.com/oauth/authorize',
      token: 'https://gitee.com/oauth/token',
      user: 'https://gitee.com/api/v5/user',
      credentialsInBody: true
    };
  }
  return {
    provider: 'generic',
    authorize: `${base}/oauth2/authorize`,
    token: `${base}/oauth2/token`,
    user: `${base}/api/user`,
    credentialsInBody: false
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // 双域名共用同一 Worker 与同一份数据。OAuth 回调固定在
    // mima.fuxicun.top（Gitee 应用注册的回调地址）；从 mima.zhoudedi.top
    // 发起登录时，回调后用一次性交接码把会话带回发起域名（见
    // handleOAuthCallback / handleOAuthHandoff），两个域名都能独立登录使用。

    // 设置CORS头
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Password',
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // 路由处理
      if (path === '/' || path === '/index.html') {
        // HTML 外壳不含用户数据：浏览器缓存 5 分钟、过期后先用旧版
        // 后台再校验（stale-while-revalidate），重复访问基本秒开；
        // 同时带 ETag，校验时可只回 304。部署新版最多延迟几分钟可见，
        // 强制刷新可立即拿到新版。
        const html = getHTML5();
        const etag = await getHTMLETag(html);
        const cacheHeaders = {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'private, max-age=300, stale-while-revalidate=604800',
          'ETag': etag,
          ...corsHeaders
        };
        if (request.headers.get('If-None-Match') === etag) {
          return new Response(null, { status: 304, headers: cacheHeaders });
        }
        return new Response(html, { headers: cacheHeaders });
      }
      
      if (path === '/api/oauth/login') {
        return handleOAuthLogin(request, env, corsHeaders);
      }
      
      if (path === '/api/oauth/callback') {
        return handleOAuthCallback(request, env, corsHeaders);
      }

      if (path === '/api/oauth/handoff') {
        return handleOAuthHandoffPage(request, env, corsHeaders);
      }

      if (path === '/api/oauth/handoff/redeem') {
        return handleOAuthHandoffRedeem(request, env, corsHeaders);
      }
      
      if (path === '/api/auth/verify') {
        return handleAuthVerify(request, env, corsHeaders);
      }
      
      if (path === '/api/auth/logout') {
        return handleLogout(request, env, corsHeaders);
      }

      // 秘钥密码：OAuth 登录后设置，之后可凭秘钥密码登录同一账号，
      // AI / 扩展 / 油猴脚本也可凭它调用 API（见 handleMasterPassword*）
      if (path === '/api/master-password/login') {
        return handleMasterPasswordLogin(request, env, corsHeaders);
      }
      if (path === '/api/master-password/set') {
        return handleMasterPasswordSet(request, env, corsHeaders);
      }
      if (path === '/api/master-password/status') {
        return handleMasterPasswordStatus(request, env, corsHeaders);
      }
      if (path === '/api/master-password' && request.method === 'DELETE') {
        return handleMasterPasswordDelete(request, env, corsHeaders);
      }
      
      if (path.startsWith('/api/passwords')) {
        if (path.endsWith('/reveal')) {
          return getActualPassword(request, env, corsHeaders);
        }
        if (path.endsWith('/history')) {
          return handlePasswordHistory(request, env, corsHeaders);
        }
        if (path === '/api/passwords/restore') {
          return handleRestorePassword(request, env, corsHeaders);
        }
        if (path === '/api/passwords/delete-history') {
          return handleDeletePasswordHistory(request, env, corsHeaders);
        }
        return handlePasswords(request, env, corsHeaders);
      }
      
      if (path.startsWith('/api/categories')) {
        return handleCategories(request, env, corsHeaders);
      }
      
      if (path === '/api/generate-password') {
        return handleGeneratePassword(request, env, corsHeaders);
      }
      
      if (path === '/api/export-encrypted') {
        return handleEncryptedExport(request, env, corsHeaders);
      }
      
      if (path === '/api/import-encrypted') {
        return handleEncryptedImport(request, env, corsHeaders);
      }
      
      if (path.startsWith('/api/webdav')) {
        return handleWebDAV(request, env, corsHeaders);
      }
      
      // 已有重复记录清理API（只合并账号密码类型，秘钥集合不自动删除）
      if (path === '/api/dedupe-passwords') {
        return handleDedupePasswords(request, env, corsHeaders);
      }

      // 登录检测和保存API
      if (path === '/api/detect-login') {
        return handleDetectLogin(request, env, corsHeaders);
      }
      
      // 自动填充API
      if (path === '/api/auto-fill') {
        return handleAutoFill(request, env, corsHeaders);
      }
      
      // 账户去重检查API
      if (path === '/api/check-duplicate') {
        return handleCheckDuplicate(request, env, corsHeaders);
      }
      
      // 更新现有密码API
      if (path === '/api/update-existing-password') {
        return handleUpdateExistingPassword(request, env, corsHeaders);
      }
      
      // 获取用户信息API
      if (path === '/api/user') {
        return handleGetUser(request, env, corsHeaders);
      }
      
      return new Response('Not Found', { status: 404, headers: corsHeaders });
    } catch (error) {
      console.error('Error:', error);
      return new Response(JSON.stringify({ 
        error: 'Internal Server Error',
        message: error.message 
      }), { 
        status: 500, 
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }
  }
};

// 允许登录使用的域名（双域名共用同一 Worker 与数据）
const ALLOWED_LOGIN_HOSTS = ['mima.fuxicun.top', 'mima.zhoudedi.top'];

// 跨域名登录交接页：在发起域名下用一次性交接码兑换会话令牌并存入本地
async function handleOAuthHandoffPage(request, env, corsHeaders) {
  const code = new URL(request.url).searchParams.get('code') || '';
  return new Response(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>登录中</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      display: flex; justify-content: center; align-items: center; height: 100vh;
      background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); margin: 0; }
    .message { background: white; padding: 30px; border-radius: 15px; text-align: center;
      box-shadow: 0 10px 25px rgba(0,0,0,0.1); max-width: 400px; }
  </style>
</head>
<body>
  <div class="message"><h3 id="msg">✅ 登录成功，正在跳转…</h3></div>
  <script>
    (async () => {
      try {
        const resp = await fetch('/api/oauth/handoff/redeem', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ code: ${JSON.stringify(code)} })
        });
        const data = await resp.json();
        if (!resp.ok || !data.token) throw new Error(data.error || '交接失败');
        localStorage.setItem('authToken', data.token);
        window.location.href = '/';
      } catch (e) {
        document.getElementById('msg').textContent = '❌ 登录交接失败，请返回首页重新登录';
        setTimeout(() => { window.location.href = '/'; }, 2000);
      }
    })();
  </script>
</body>
</html>`, { headers: { 'Content-Type': 'text/html; charset=utf-8', ...corsHeaders } });
}

// 一次性交接码兑换：读后立即删除，过期或已用过的码一律拒绝
async function handleOAuthHandoffRedeem(request, env, corsHeaders) {
  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }),
      { status: 405, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
  }
  try {
    const { code } = await request.json();
    if (!code || typeof code !== 'string') throw new Error('missing code');
    const key = `oauth_handoff_${code}`;
    const stored = await env.PASSWORD_KV.get(key);
    if (!stored) {
      return new Response(JSON.stringify({ error: '交接码无效或已过期' }),
        { status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
    }
    await env.PASSWORD_KV.delete(key);
    const { sessionToken } = JSON.parse(stored);
    return new Response(JSON.stringify({ success: true, token: sessionToken }),
      { headers: { 'Content-Type': 'application/json', ...corsHeaders } });
  } catch (error) {
    return new Response(JSON.stringify({ error: '交接失败: ' + error.message }),
      { status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
  }
}

// OAuth登录处理 - 修正版本
async function handleOAuthLogin(request, env, corsHeaders) {
  try {
    console.log('OAuth login request received');

    // 检查必要的环境变量
    if (!env.OAUTH_BASE_URL || !env.OAUTH_CLIENT_ID || !env.OAUTH_REDIRECT_URI) {
      console.error('Missing OAuth configuration');
      return new Response(JSON.stringify({ 
        error: 'OAuth configuration missing',
        details: 'Please configure OAUTH_BASE_URL, OAUTH_CLIENT_ID, and OAUTH_REDIRECT_URI'
      }), {
        status: 500,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    // 二开：占位 Client ID 尚未替换为真实 GitHub OAuth App 时，给出明确提示，
    // 避免用户跳转到 GitHub 后撞到 404 / "Application not found" 而困惑。
    if (/^Iv1\.ce420dca9b679885$/i.test(env.OAUTH_CLIENT_ID) || /^PLACEHOLDER/i.test(env.OAUTH_CLIENT_ID)) {
      return new Response(JSON.stringify({
        error: 'OAuth Client ID 尚未配置',
        details: '当前使用的是占位 Client ID。请先在 https://github.com/settings/developers 创建 OAuth App（回调地址填 ' + env.OAUTH_REDIRECT_URI + '），把真实 Client ID 填入 wrangler.toml 的 OAUTH_CLIENT_ID，并将 Client Secret 设为 Worker 加密 Secret 后重新部署。'
      }), {
        status: 500,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const state = generateRandomString(32);

    // 构建授权URL（二开：按 OAuth 提供商解析端点，兼容 GitHub）
    const endpoints = resolveOAuthEndpoints(env);
    const authUrl = new URL(endpoints.authorize);
    authUrl.searchParams.set('client_id', env.OAUTH_CLIENT_ID);
    authUrl.searchParams.set('redirect_uri', env.OAUTH_REDIRECT_URI);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('state', state);

    // 保存state到KV，有效期10分钟；同时记住发起登录的域名，
    // 回调后把会话交接回该域名（只允许白名单内的两个域名）。
    const requestHost = new URL(request.url).hostname;
    const returnHost = ALLOWED_LOGIN_HOSTS.includes(requestHost) ? requestHost : null;
    await env.PASSWORD_KV.put(`oauth_state_${state}`,
      JSON.stringify({ returnHost }), { expirationTtl: 600 });

    console.log('Generated OAuth URL:', authUrl.toString());

    return new Response(JSON.stringify({ 
      success: true,
      authUrl: authUrl.toString(),
      state: state 
    }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });

  } catch (error) {
    console.error('OAuth login error:', error);
    return new Response(JSON.stringify({
      error: 'Failed to generate OAuth URL',
      details: error.message
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// OAuth回调处理 - 修正版本
async function handleOAuthCallback(request, env, corsHeaders) {
  const url = new URL(request.url);
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  const error = url.searchParams.get('error');

  console.log('OAuth callback received:', { code: !!code, state, error });

  if (error) {
    return new Response(`<!DOCTYPE html>
    <html lang="zh-CN">
    <head>
      <meta charset="UTF-8">
      <title>OAuth 登录失败</title>
      <style>
        body { 
          font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; 
          display: flex; 
          justify-content: center; 
          align-items: center; 
          height: 100vh; 
          background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%); 
          margin: 0; 
        }
        .message { 
          background: white; 
          padding: 30px; 
          border-radius: 15px; 
          text-align: center; 
          box-shadow: 0 10px 25px rgba(0,0,0,0.1); 
          max-width: 400px; 
        }
        h3 { color: #ef4444; margin-bottom: 15px; }
        p { color: #6b7280; margin-bottom: 20px; }
      </style>
    </head>
    <body>
      <div class="message">
        <h3>❌ OAuth 登录失败</h3>
        <p>错误信息: ${error}</p>
        <button onclick="window.close()" style="padding: 10px 20px; background: #ef4444; color: white; border: none; border-radius: 5px; cursor: pointer;">关闭窗口</button>
      </div>
    </body>
    </html>`, {
      status: 400,
      headers: { 'Content-Type': 'text/html', ...corsHeaders }
    });
  }

  if (!code || !state) {
    return new Response(`<!DOCTYPE html>
    <html lang="zh-CN">
    <head>
      <meta charset="UTF-8">
      <title>OAuth 参数错误</title>
      <style>
        body { 
          font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; 
          display: flex; 
          justify-content: center; 
          align-items: center; 
          height: 100vh; 
          background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%); 
          margin: 0; 
        }
        .message { 
          background: white; 
          padding: 30px; 
          border-radius: 15px; 
          text-align: center; 
          box-shadow: 0 10px 25px rgba(0,0,0,0.1); 
          max-width: 400px; 
        }
      </style>
    </head>
    <body>
      <div class="message">
        <h3>❌ 缺少必要参数</h3>
        <p>OAuth 回调缺少 code 或 state 参数</p>
        <button onclick="window.location.href='/'" style="padding: 10px 20px; background: #6366f1; color: white; border: none; border-radius: 5px; cursor: pointer;">返回首页</button>
      </div>
    </body>
    </html>`, {
      status: 400,
      headers: { 'Content-Type': 'text/html', ...corsHeaders }
    });
  }

  // 验证state
  const storedState = await env.PASSWORD_KV.get(`oauth_state_${state}`);
  if (!storedState) {
    return new Response(`<!DOCTYPE html>
    <html lang="zh-CN">
    <head>
      <meta charset="UTF-8">
      <title>OAuth State 验证失败</title>
      <style>
        body { 
          font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; 
          display: flex; 
          justify-content: center; 
          align-items: center; 
          height: 100vh; 
          background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%); 
          margin: 0; 
        }
        .message { 
          background: white; 
          padding: 30px; 
          border-radius: 15px; 
          text-align: center; 
          box-shadow: 0 10px 25px rgba(0,0,0,0.1); 
          max-width: 400px; 
        }
      </style>
    </head>
    <body>
      <div class="message">
        <h3>❌ State 验证失败</h3>
        <p>无效的 state 参数，可能是过期或被篡改</p>
        <button onclick="window.location.href='/'" style="padding: 10px 20px; background: #6366f1; color: white; border-radius: 5px; cursor: pointer;">返回首页</button>
      </div>
    </body>
    </html>`, {
      status: 400,
      headers: { 'Content-Type': 'text/html', ...corsHeaders }
    });
  }

  // 删除已使用的state，并取出发起登录的域名
  await env.PASSWORD_KV.delete(`oauth_state_${state}`);
  let returnHost = null;
  try {
    const parsed = JSON.parse(storedState);
    if (parsed && ALLOWED_LOGIN_HOSTS.includes(parsed.returnHost)) {
      returnHost = parsed.returnHost;
    }
  } catch (e) { /* 旧版 state 值 'valid'，无发起域名信息 */ }

  try {
    console.log('Exchanging code for token...');

    // 二开：按 OAuth 提供商解析端点，兼容 GitHub
    const endpoints = resolveOAuthEndpoints(env);

    // 交换授权码获取访问令牌
    const tokenResponse = await fetch(endpoints.token, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        // 显式要求 JSON 响应，避免返回 application/x-www-form-urlencoded
        'Accept': 'application/json',
        'Authorization': `Basic ${btoa(`${env.OAUTH_CLIENT_ID}:${env.OAUTH_CLIENT_SECRET}`)}`
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code,
        redirect_uri: env.OAUTH_REDIRECT_URI,
        // GitHub / Gitee 都要求 client_id、client_secret 放在 body（Gitee 文档亦建议放 body）
        ...(endpoints.credentialsInBody ? {
          client_id: env.OAUTH_CLIENT_ID,
          client_secret: env.OAUTH_CLIENT_SECRET
        } : {})
      })
    });

    console.log('Token response status:', tokenResponse.status);

    if (!tokenResponse.ok) {
      const errorText = await tokenResponse.text();
      console.error('Token exchange failed:', errorText);
      throw new Error(`Token exchange failed: ${tokenResponse.status} - ${errorText}`);
    }

    // GitHub 在极少数情况下仍返回表单串，做兼容解析
    let tokenData;
    const tokenText = await tokenResponse.text();
    try {
      tokenData = JSON.parse(tokenText);
    } catch (e) {
      tokenData = Object.fromEntries(new URLSearchParams(tokenText));
    }
    console.log('Token data received:', { access_token: !!tokenData.access_token });

    // 获取用户信息（Gitee 的 /api/v5/user 要求 access_token 作为 query 参数）
    let userUrl = endpoints.user;
    if (endpoints.provider === 'gitee') {
      const u = new URL(endpoints.user);
      u.searchParams.set('access_token', tokenData.access_token);
      userUrl = u.toString();
    }
    const userResponse = await fetch(userUrl, {
      headers: {
        'Authorization': `Bearer ${tokenData.access_token}`,
        'Accept': 'application/json',
        // GitHub / Gitee API 均要求 User-Agent
        'User-Agent': 'spassword-worker'
      }
    });

    console.log('User response status:', userResponse.status);

    if (!userResponse.ok) {
      const errorText = await userResponse.text();
      console.error('Failed to get user info:', errorText);
      throw new Error(`Failed to get user info: ${userResponse.status} - ${errorText}`);
    }

    const userData = await userResponse.json();
    // 二开：GitHub 字段映射 -> 上游期望的通用字段
    userData.username = userData.username || userData.login;
    userData.nickname = userData.nickname || userData.name || userData.login;
    userData.avatar_template = userData.avatar_template || userData.avatar_url;
    console.log('User data received:', { id: userData.id, username: userData.username });

    // 检查用户授权
    if (env.OAUTH_ID && userData.id.toString() !== env.OAUTH_ID) {
      return new Response(`
        <!DOCTYPE html>
        <html lang="zh-CN">
          <head>
            <meta charset="UTF-8">
            <title>访问被拒绝</title>
            <style>
              body { 
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; 
                display: flex; 
                justify-content: center; 
                align-items: center; 
                height: 100vh; 
                background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%);
                margin: 0;
              }
              .message { 
                background: white; 
                padding: 30px; 
                border-radius: 15px; 
                text-align: center;
                box-shadow: 0 10px 25px rgba(0,0,0,0.1);
                max-width: 400px;
              }
              h3 { color: #ef4444; margin-bottom: 15px; }
              p { color: #6b7280; margin-bottom: 20px; }
              .user-info { 
                background: #f8fafc; 
                padding: 15px; 
                border-radius: 8px; 
                margin: 15px 0;
                font-family: monospace;
                font-size: 14px;
              }
            </style>
          </head>
          <body>
            <div class="message">
              <h3>🚫 访问被拒绝</h3>
              <p>抱歉，您没有访问此密码管理器的权限。</p>
              <div class="user-info">
                用户ID: ${userData.id}<br>
                用户名: ${userData.username}<br>
                授权ID: ${env.OAUTH_ID || '未设置'}
              </div>
              <p style="font-size: 12px;">如需访问权限，请联系管理员。</p>
              <button onclick="window.location.href='/'" style="padding: 10px 20px; background: #ef4444; color: white; border: none; border-radius: 5px; cursor: pointer;">返回首页</button>
            </div>
          </body>
        </html>
      `, {
        status: 403,
        headers: { 'Content-Type': 'text/html', ...corsHeaders }
      });
    }

    // 创建会话令牌
    const sessionToken = generateRandomString(64);
    const userSession = {
      userId: userData.id.toString(),
      username: userData.username,
      nickname: userData.nickname || userData.username,
      email: userData.email || '',
      avatar: userData.avatar_template || 'https://yanxuan.nosdn.127.net/233a2a8170847d3287ec058c51cf60a9.jpg',
      loginAt: new Date().toISOString(),
      authMethod: 'oauth'
    };

    // 保存会话，有效期7天
    await env.PASSWORD_KV.put(`session_${sessionToken}`, JSON.stringify(userSession), { 
      expirationTtl: 86400 * 7
    });

    console.log('Session created for user:', userData.username);

    // 从另一个域名发起的登录：生成一次性交接码（3 分钟有效、用后即删），
    // 跳回发起域名兑换会话令牌，避免令牌只存在回调域名下。
    if (returnHost && returnHost !== url.hostname) {
      const handoffCode = generateRandomString(48);
      await env.PASSWORD_KV.put(`oauth_handoff_${handoffCode}`,
        JSON.stringify({ sessionToken }), { expirationTtl: 180 });
      return Response.redirect(
        `https://${returnHost}/api/oauth/handoff?code=${handoffCode}`, 302);
    }

    return new Response(`
      <!DOCTYPE html>
      <html lang="zh-CN">
        <head>
          <meta charset="UTF-8">
          <title>登录成功</title>
          <style>
            body { 
              font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; 
              display: flex; 
              justify-content: center; 
              align-items: center; 
              height: 100vh; 
              background: linear-gradient(135deg, #10b981 0%, #059669 100%);
              margin: 0;
            }
            .message { 
              background: white; 
              padding: 30px; 
              border-radius: 15px; 
              text-align: center;
              box-shadow: 0 10px 25px rgba(0,0,0,0.1);
              max-width: 400px;
            }
            h3 { color: #10b981; margin-bottom: 15px; }
            .user-info {
              display: flex;
              align-items: center;
              gap: 15px;
              margin: 20px 0;
              padding: 15px;
              background: #f8fafc;
              border-radius: 10px;
            }
            .avatar {
              width: 50px;
              height: 50px;
              border-radius: 50%;
              background: linear-gradient(135deg, #6366f1, #8b5cf6);
              display: flex;
              align-items: center;
              justify-content: center;
              color: white;
              font-weight: bold;
              font-size: 18px;
            }
            .loading {
              display: inline-block;
              width: 20px;
              height: 20px;
              border: 3px solid #f3f3f3;
              border-top: 3px solid #10b981;
              border-radius: 50%;
              animation: spin 1s linear infinite;
            }
            @keyframes spin {
              0% { transform: rotate(0deg); }
              100% { transform: rotate(360deg); }
            }
          </style>
        </head>
        <body>
          <div class="message">
            <h3>✅ 登录成功</h3>
            <div class="user-info">
              <div class="avatar">${userSession.avatar ? `<img src="${userSession.avatar}" style="width:100%;height:100%;border-radius:50%;object-fit:cover;">` : userSession.nickname.charAt(0).toUpperCase()}</div>
              <div>
                <div style="font-weight: bold;">${userSession.nickname}</div>
                <div style="color: #6b7280; font-size: 14px;">${userSession.email}</div>
              </div>
            </div>
            <p><div class="loading"></div> 正在跳转到密码管理器...</p>
          </div>
          <script>
            // 保存认证令牌
            localStorage.setItem('authToken', '${sessionToken}');
            
            // 1秒后跳转到首页
            setTimeout(() => {
              window.location.href = '/';
            }, 1000);
          </script>
        </body>
      </html>
    `, {
      headers: { 'Content-Type': 'text/html', ...corsHeaders }
    });

  } catch (error) {
    console.error('OAuth callback error:', error);
    return new Response(`<!DOCTYPE html>
    <html lang="zh-CN">
    <head>
      <meta charset="UTF-8">
      <title>登录失败</title>
      <style>
        body { 
          font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; 
          display: flex; 
          justify-content: center; 
          align-items: center; 
          height: 100vh; 
          background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%); 
          margin: 0; 
        }
        .message { 
          background: white; 
          padding: 30px; 
          border-radius: 15px; 
          text-align: center; 
          box-shadow: 0 10px 25px rgba(0,0,0,0.1); 
          max-width: 500px; 
        }
        h3 { color: #ef4444; margin-bottom: 15px; }
        .error-details { 
          background: #fef2f2; 
          border: 1px solid #fecaca; 
          border-radius: 8px; 
          padding: 15px; 
          margin: 15px 0; 
          text-align: left; 
          font-family: monospace; 
          font-size: 12px; 
          color: #991b1b; 
        }
      </style>
    </head>
    <body>
      <div class="message">
        <h3>❌ 登录处理失败</h3>
        <p>OAuth 认证过程中发生错误，请稍后重试。</p>
        <div class="error-details">
          错误详情: ${error.message}
        </div>
        <button onclick="window.location.href='/'" style="padding: 10px 20px; background: #6366f1; color: white; border: none; border-radius: 5px; cursor: pointer;">返回首页重试</button>
      </div>
    </body>
    </html>`, {
      status: 500,
      headers: { 'Content-Type': 'text/html', ...corsHeaders }
    });
  }
}

// 验证登录状态
async function handleAuthVerify(request, env, corsHeaders) {
  const userData = await verifySession(request, env);
  if (userData) {
    return new Response(JSON.stringify({
      authenticated: true,
      user: userData
    }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
  return new Response(JSON.stringify({ authenticated: false }), {
    headers: { 'Content-Type': 'application/json', ...corsHeaders }
  });
}
// 获取用户信息API
async function handleGetUser(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  return new Response(JSON.stringify({
    id: session.userId,
    username: session.username,
    nickname: session.nickname,
    email: session.email,
    avatar: session.avatar
  }), {
    headers: { 'Content-Type': 'application/json', ...corsHeaders }
  });
}

// 登出处理
async function handleLogout(request, env, corsHeaders) {
  const token = request.headers.get('Authorization')?.replace('Bearer ', '');

  if (token) {
    await env.PASSWORD_KV.delete(`session_${token}`);
  }

  return new Response(JSON.stringify({ success: true }), {
    headers: { 'Content-Type': 'application/json', ...corsHeaders }
  });
}

// 密码历史记录功能
async function savePasswordHistory(existingPassword, userId, env) {
  const historyEntry = {
    id: generateId(),
    passwordId: existingPassword.id,
    oldPassword: existingPassword.password, // 已加密
    changedAt: new Date().toISOString(),
    reason: 'password_update'
  };

  // 保存到历史记录（保留最近5次变更）
  const historyKey = `password_history_${userId}_${existingPassword.id}`;
  const existingHistory = await env.PASSWORD_KV.get(historyKey);
  let history = existingHistory ? JSON.parse(existingHistory) : [];

  history.unshift(historyEntry);
  if (history.length > 5) {
    history = history.slice(0, 5); // 只保留最近5次
  }

  await env.PASSWORD_KV.put(historyKey, JSON.stringify(history));
}

// 获取密码历史记录API
async function handlePasswordHistory(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const url = new URL(request.url);
  const pathParts = url.pathname.split('/');
  const passwordId = pathParts[pathParts.length - 2]; // 获取密码ID
  const userId = session.userId;

  try {
    const historyData = await env.PASSWORD_KV.get(`password_history_${userId}_${passwordId}`);
    const history = historyData ? JSON.parse(historyData) : [];

    // 解密历史密码
    const decryptedHistory = await Promise.all(
      history.map(async (entry) => ({
        ...entry,
        oldPassword: await decryptPassword(entry.oldPassword, userId)
      }))
    );

    return new Response(JSON.stringify({ history: decryptedHistory }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (error) {
    console.error('获取历史记录失败:', error);
    return new Response(JSON.stringify({ 
      error: '获取历史记录失败',
      message: error.message 
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// 恢复历史密码API
async function handleRestorePassword(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const { passwordId, historyId } = await request.json();
  const userId = session.userId;

  try {
    // 获取当前密码
    const currentPasswordData = await env.PASSWORD_KV.get(`password_${userId}_${passwordId}`);
    if (!currentPasswordData) {
      return new Response(JSON.stringify({ error: '密码不存在' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const currentPassword = JSON.parse(currentPasswordData);

    // 获取历史记录
    const historyData = await env.PASSWORD_KV.get(`password_history_${userId}_${passwordId}`);
    const history = historyData ? JSON.parse(historyData) : [];

    const historyEntry = history.find(h => h.id === historyId);
    if (!historyEntry) {
      return new Response(JSON.stringify({ error: '历史记录不存在' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    // 保存当前密码到历史记录
    await savePasswordHistory(currentPassword, userId, env);

    // 恢复历史密码
    const updatedPassword = {
      ...currentPassword,
      password: historyEntry.oldPassword, // 历史密码已经是加密的
      updatedAt: new Date().toISOString(),
      restoredFrom: historyEntry.id
    };

    await env.PASSWORD_KV.put(`password_${userId}_${passwordId}`, JSON.stringify(updatedPassword));

    return new Response(JSON.stringify({ 
      success: true, 
      message: '密码已恢复到历史版本' 
    }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (error) {
    console.error('恢复密码失败:', error);
    return new Response(JSON.stringify({ 
      error: '恢复密码失败',
      message: error.message 
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// 删除历史密码记录API - 新增功能
async function handleDeletePasswordHistory(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const { passwordId, historyId } = await request.json();
  const userId = session.userId;

  try {
    // 获取历史记录
    const historyKey = `password_history_${userId}_${passwordId}`;
    const historyData = await env.PASSWORD_KV.get(historyKey);
    
    if (!historyData) {
      return new Response(JSON.stringify({ error: '历史记录不存在' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    let history = JSON.parse(historyData);
    const originalLength = history.length;

    // 如果是删除所有历史记录
    if (historyId === 'all') {
      await env.PASSWORD_KV.delete(historyKey);
      return new Response(JSON.stringify({ 
        success: true, 
        message: `已删除所有 ${originalLength} 条历史记录`,
        deletedCount: originalLength
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    // 删除指定的历史记录
    history = history.filter(h => h.id !== historyId);

    if (history.length === originalLength) {
      return new Response(JSON.stringify({ error: '要删除的历史记录不存在' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    // 更新历史记录
    if (history.length === 0) {
      await env.PASSWORD_KV.delete(historyKey);
    } else {
      await env.PASSWORD_KV.put(historyKey, JSON.stringify(history));
    }

    return new Response(JSON.stringify({ 
      success: true, 
      message: '历史记录已删除',
      deletedCount: 1,
      remainingCount: history.length
    }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (error) {
    console.error('删除历史记录失败:', error);
    return new Response(JSON.stringify({ 
      error: '删除历史记录失败',
      message: error.message 
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// 密码条目处理 - 增加分页功能和历史记录
async function handlePasswords(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const url = new URL(request.url);
  const id = url.pathname.split('/').pop();
  const userId = session.userId;

  // 获取分页参数
  const page = parseInt(url.searchParams.get('page')) || 1;
  const limit = parseInt(url.searchParams.get('limit')) || 50;
  const search = url.searchParams.get('search') || '';
  const category = url.searchParams.get('category') || '';

  switch (request.method) {
    case 'GET':
      if (id && id !== 'passwords') {
        try {
          const password = await env.PASSWORD_KV.get(`password_${userId}_${id}`);
          if (password) {
            return new Response(password, {
              headers: { 'Content-Type': 'application/json', ...corsHeaders }
            });
          }
          return new Response(JSON.stringify({ error: '未找到' }), {
            status: 404,
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        } catch (error) {
          console.error('获取密码失败:', error);
          return new Response(JSON.stringify({ 
            error: '获取密码失败',
            message: error.message 
          }), {
            status: 500,
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        }
      } else {
        try {
          // 获取所有密码
          const list = await env.PASSWORD_KV.list({ prefix: `password_${userId}_` });
          let passwords = [];

          for (const key of list.keys) {
            try {
              const data = await env.PASSWORD_KV.get(key.name);
              if (data) {
                const passwordData = JSON.parse(data);
                const masked = {
                  ...passwordData,
                  password: passwordData.password ? '••••••••' : ''
                };
                // 二开：秘钥类型条目的每个 value 也做脱敏（保持 label 可见）
                if (Array.isArray(passwordData.secrets)) {
                  masked.secrets = passwordData.secrets.map(s => ({
                    ...s,
                    value: s.value ? '••••••••' : ''
                  }));
                }
                passwords.push(masked);
              }
            } catch (error) {
              console.error('解析密码数据失败:', error);
              continue;
            }
          }
          
          // 排序
          passwords.sort((a, b) => {
            if (a.category !== b.category) {
              return (a.category || '其他').localeCompare(b.category || '其他');
            }
            return a.siteName.localeCompare(b.siteName);
          });
          
          // 过滤
          let filteredPasswords = passwords;
          
          if (search) {
            const searchLower = search.toLowerCase();
            filteredPasswords = filteredPasswords.filter(p =>
              (p.siteName || '').toLowerCase().includes(searchLower) ||
              (p.username || '').toLowerCase().includes(searchLower) ||
              (p.notes && p.notes.toLowerCase().includes(searchLower)) ||
              (p.url && p.url.toLowerCase().includes(searchLower)) ||
              // 二开：秘钥条目的 label 也纳入搜索
              (Array.isArray(p.secrets) && p.secrets.some(s => (s.label || '').toLowerCase().includes(searchLower)))
            );
          }
          
          if (category) {
            filteredPasswords = filteredPasswords.filter(p => p.category === category);
          }
          
          // 分页
          const total = filteredPasswords.length;
          const totalPages = Math.ceil(total / limit);
          const startIndex = (page - 1) * limit;
          const endIndex = startIndex + limit;
          const paginatedPasswords = filteredPasswords.slice(startIndex, endIndex);
          
          return new Response(JSON.stringify({
            passwords: paginatedPasswords,
            pagination: {
              page,
              limit,
              total,
              totalPages,
              hasNext: page < totalPages,
              hasPrev: page > 1
            }
          }), {
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        } catch (error) {
          console.error('获取密码列表失败:', error);
          return new Response(JSON.stringify({ 
            error: '获取密码列表失败',
            message: error.message,
            passwords: [],
            pagination: {
              page: 1,
              limit: 50,
              total: 0,
              totalPages: 0,
              hasNext: false,
              hasPrev: false
            }
          }), {
            status: 500,
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        }
      }
      
    case 'POST':
      try {
        const newPassword = await request.json();
        newPassword.entryType = newPassword.entryType === 'secret' ? 'secret' : 'password';
        newPassword.siteName = String(newPassword.siteName || '').trim();
        newPassword.username = String(newPassword.username || '').trim();
        newPassword.url = String(newPassword.url || '').trim();
        if (!newPassword.siteName && newPassword.url) {
          newPassword.siteName = normalizeDomainFromUrl(newPassword.url);
        }
        if (newPassword.entryType === 'password' && (!newPassword.username || !newPassword.password)) {
          return new Response(JSON.stringify({ error: '账号密码类型需要填写用户名和密码' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        }
        if (newPassword.entryType === 'secret' && (!Array.isArray(newPassword.secrets) || newPassword.secrets.length === 0)) {
          return new Response(JSON.stringify({ error: '秘钥集合至少需要一个秘钥条目' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        }

        // 检查重复：同类型、同域名、同用户名只保留一条。
        // 秘钥集合的用户名/密码可选；填了用户名时同样参与去重，没填则允许多条。
        const duplicateCheck = await checkForDuplicates(newPassword, userId, env, true);
        if (duplicateCheck.isDuplicate) {
          return new Response(JSON.stringify({
            error: duplicateCheck.isIdentical ? '检测到完全相同的账户' : '检测到相同账号',
            duplicate: true,
            identical: !!duplicateCheck.isIdentical,
            passwordChanged: !!duplicateCheck.passwordChanged,
            existing: duplicateCheck.existing,
            message: '该账户已存在：' + (duplicateCheck.existing.siteName || '') + ' - ' + (duplicateCheck.existing.username || '') + '，请编辑已有记录，不要重复新建'
          }), {
            status: 409,
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        }

        // 幂等 ID：同一身份重复提交（并发、KV 列表最终一致扫不到刚写入的记录）
        // 会落到同一个 KV key 覆盖，而不是生成多条随机 ID 记录。
        newPassword.id = await deterministicEntryId(userId, newPassword);
        const sameKeyData = await env.PASSWORD_KV.get(`password_${userId}_${newPassword.id}`);
        if (sameKeyData) {
          try {
            const sameKeyEntry = JSON.parse(sameKeyData);
            if (identityKeyFor(sameKeyEntry) === identityKeyFor(newPassword) && identityKeyFor(newPassword)) {
              return new Response(JSON.stringify({
                error: '检测到相同账号',
                duplicate: true,
                existing: publicExisting(sameKeyEntry),
                message: '该账户已存在，请编辑已有记录，不要重复新建'
              }), {
                status: 409,
                headers: { 'Content-Type': 'application/json', ...corsHeaders }
              });
            }
            newPassword.id = generateId();
          } catch (e) {
            newPassword.id = generateId();
          }
        }
        newPassword.userId = userId;
        newPassword.createdAt = new Date().toISOString();
        newPassword.updatedAt = newPassword.createdAt;
        newPassword.password = newPassword.password
          ? await encryptPassword(String(newPassword.password), userId)
          : '';
        // 二开：秘钥类型条目的 value 逐个加密
        if (newPassword.entryType === 'secret' && Array.isArray(newPassword.secrets)) {
          newPassword.secrets = await encryptSecrets(newPassword.secrets, userId);
        }

        await env.PASSWORD_KV.put(`password_${userId}_${newPassword.id}`, JSON.stringify(newPassword));

        const responseData = {
          ...newPassword,
          password: newPassword.password ? '••••••••' : '',
          secrets: Array.isArray(newPassword.secrets)
            ? newPassword.secrets.map(s => ({ ...s, value: s.value ? '••••••••' : '' }))
            : undefined
        };

        return new Response(JSON.stringify(responseData), {
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      } catch (error) {
        console.error('创建密码失败:', error);
        return new Response(JSON.stringify({
          error: '创建密码失败',
          message: error.message
        }), {
          status: 500,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      }

    case 'PUT':
      if (!id || id === 'passwords') {
        return new Response(JSON.stringify({ error: '缺少ID' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      }

      try {
        const existingPassword = await env.PASSWORD_KV.get(`password_${userId}_${id}`);
        if (!existingPassword) {
          return new Response(JSON.stringify({ error: '未找到' }), {
            status: 404,
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        }

        const updateData = await request.json();
        const existingPasswordData = JSON.parse(existingPassword);
        const updatedPassword = { ...existingPasswordData, ...updateData, id };
        updatedPassword.entryType = updatedPassword.entryType === 'secret' ? 'secret' : 'password';
        updatedPassword.username = String(updatedPassword.username || '').trim();
        updatedPassword.url = String(updatedPassword.url || '').trim();
        updatedPassword.updatedAt = new Date().toISOString();
        delete updatedPassword.clearPassword;

        // 身份（类型+域名+用户名）被改动时，不允许改成与另一条记录相同；
        // 身份没变时不拦截，避免已有重复记录连编辑都保存不了（先用一键清理合并）。
        const oldIdentity = identityKeyFor(existingPasswordData);
        const newIdentity = identityKeyFor(updatedPassword);
        if (newIdentity && newIdentity !== oldIdentity) {
          const duplicateCheck = await checkForDuplicates({ ...updatedPassword, id }, userId, env, false);
          if (duplicateCheck.isDuplicate) {
            return new Response(JSON.stringify({
              error: '检测到相同账号',
              duplicate: true,
              existing: duplicateCheck.existing,
              message: '该网站下已有相同用户名的记录，请不要重复保存'
            }), {
              status: 409,
              headers: { 'Content-Type': 'application/json', ...corsHeaders }
            });
          }
        }

        // 密码：填了新值才更新；留空保持不变；clearPassword=true 才清空
        // （秘钥集合的平台登录密码可选，允许清空）。
        if (updateData.clearPassword) {
          if (existingPasswordData.password) {
            await savePasswordHistory(existingPasswordData, userId, env);
          }
          updatedPassword.password = '';
        } else if (updateData.password) {
          const oldDecryptedPassword = existingPasswordData.password
            ? await decryptPassword(existingPasswordData.password, userId)
            : '';
          if (oldDecryptedPassword !== updateData.password) {
            await savePasswordHistory(existingPasswordData, userId, env);
          }
          updatedPassword.password = await encryptPassword(String(updateData.password), userId);
        } else {
          updatedPassword.password = existingPasswordData.password || '';
        }

        // 二开：秘钥类型条目处理——占位符表示保留原密文，新值则加密
        if (Array.isArray(updateData.secrets)) {
          const oldSecrets = Array.isArray(existingPasswordData.secrets) ? existingPasswordData.secrets : [];
          const oldById = {};
          oldSecrets.forEach(s => { if (s.id) oldById[s.id] = s; });
          const processed = [];
          for (const s of updateData.secrets) {
            if (s.value === '••••••••' && s.id && oldById[s.id]) {
              processed.push({ ...oldById[s.id], label: s.label });
            } else {
              processed.push({
                ...s,
                id: s.id || generateId(),
                value: s.value ? await encryptPassword(String(s.value), userId) : ''
              });
            }
          }
          updatedPassword.secrets = processed;
        }

        await env.PASSWORD_KV.put(`password_${userId}_${id}`, JSON.stringify(updatedPassword));

        const updatedResponseData = {
          ...updatedPassword,
          password: updatedPassword.password ? '••••••••' : '',
          secrets: Array.isArray(updatedPassword.secrets)
            ? updatedPassword.secrets.map(s => ({ ...s, value: s.value ? '••••••••' : '' }))
            : undefined
        };

        return new Response(JSON.stringify(updatedResponseData), {
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      } catch (error) {
        console.error('更新密码失败:', error);
        return new Response(JSON.stringify({
          error: '更新密码失败',
          message: error.message
        }), {
          status: 500,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      }

    case 'DELETE':
      if (!id || id === 'passwords') {
        return new Response(JSON.stringify({ error: '缺少ID' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      }
      
      try {
        // 删除密码和相关历史记录
        await env.PASSWORD_KV.delete(`password_${userId}_${id}`);
        await env.PASSWORD_KV.delete(`password_history_${userId}_${id}`);
        
        return new Response(JSON.stringify({ success: true }), {
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      } catch (error) {
        console.error('删除密码失败:', error);
        return new Response(JSON.stringify({ 
          error: '删除密码失败',
          message: error.message 
        }), {
          status: 500,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
      }
      
    default:
      return new Response('Method not allowed', { 
        status: 405, 
        headers: corsHeaders 
      });
  }
}

// ===== 账号身份规范化与去重 =====
// 身份 = 记录类型 + 域名 + 用户名（小写）。自动保存与手动新建共用同一套规则。
function normalizeDomainFromUrl(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  try {
    return new URL(raw).hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
  } catch (e) {
    return raw.toLowerCase()
      .replace(/^https?:\/\//, '')
      .split('/')[0]
      .replace(/:\d+$/, '')
      .replace(/\.$/, '')
      .replace(/^www\./, '');
  }
}

function normalizeUsername(value) {
  return String(value || '').trim().toLowerCase();
}

function entryTypeOf(entry) {
  return entry && entry.entryType === 'secret' ? 'secret' : 'password';
}

function identityKeyFor(entry) {
  const domain = normalizeDomainFromUrl(entry && (entry.url || entry.siteName));
  const username = normalizeUsername(entry && entry.username);
  if (!domain || !username) return '';
  return entryTypeOf(entry) + '|' + domain + '|' + username;
}

// 同一身份生成同一个 ID。KV 是最终一致的：刚写入的记录短时间内可能扫不到，
// 随机 ID 会让并发/重复提交各建一条；确定性 ID 让它们落到同一个 key 覆盖。
async function deterministicEntryId(userId, entry) {
  const key = identityKeyFor(entry);
  if (!key) return generateId();
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(userId + '|' + key)
  );
  const hex = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
  return 'entry_' + hex.slice(0, 40);
}

async function listAllPasswordEntries(userId, env) {
  const entries = [];
  let cursor;
  do {
    const list = await env.PASSWORD_KV.list({
      prefix: `password_${userId}_`,
      ...(cursor ? { cursor } : {})
    });
    for (const key of list.keys) {
      const data = await env.PASSWORD_KV.get(key.name);
      if (!data) continue;
      try { entries.push(JSON.parse(data)); } catch (e) { /* 跳过损坏记录 */ }
    }
    cursor = list.list_complete ? undefined : list.cursor;
  } while (cursor);
  return entries;
}

// 对外返回已有记录时不带真实密码/秘钥值（扩展只需要 id 与站点信息）。
function publicExisting(entry) {
  if (!entry) return entry;
  const copy = { ...entry, password: entry.password ? '••••••••' : '' };
  if (Array.isArray(entry.secrets)) {
    copy.secrets = entry.secrets.map(s => ({ ...s, value: s.value ? '••••••••' : '' }));
  }
  return copy;
}

function byNewest(a, b) {
  return new Date(b.updatedAt || b.createdAt || 0) - new Date(a.updatedAt || a.createdAt || 0);
}

// 检查重复账户。已有重复条时扫描全部候选：优先密码完全相同的一条，其次更新时间最新的一条，
// 不再只看扫到的第一条（第一条可能是旧密码/半截密码，会误判为密码变更）。
// options.includeSecret=true 时，带用户名的秘钥集合也算同一账号（自动保存/填充场景）；
// 手动新建默认只与同类型比较，允许同平台另建秘钥集合保存平台登录信息。
async function checkForDuplicates(newPassword, userId, env, checkPassword = false, options = {}) {
  const domain = normalizeDomainFromUrl(newPassword && (newPassword.url || newPassword.siteName));
  const username = normalizeUsername(newPassword && newPassword.username);
  if (!domain || !username) {
    return { isDuplicate: false };
  }

  try {
    const entries = await listAllPasswordEntries(userId, env);
    const candidates = entries.filter(existing => {
      if (newPassword.id && existing.id === newPassword.id) return false;
      if (!options.includeSecret && entryTypeOf(existing) !== entryTypeOf(newPassword)) return false;
      return normalizeDomainFromUrl(existing.url || existing.siteName) === domain &&
             normalizeUsername(existing.username) === username;
    });

    if (candidates.length === 0) {
      return { isDuplicate: false };
    }
    candidates.sort(byNewest);

    if (checkPassword && newPassword.password) {
      for (const candidate of candidates) {
        const existingPassword = candidate.password
          ? await decryptPassword(candidate.password, userId)
          : '';
        if (existingPassword === newPassword.password) {
          return {
            isDuplicate: true,
            isIdentical: true,
            duplicateCount: candidates.length,
            existing: publicExisting(candidate)
          };
        }
      }
      return {
        isDuplicate: true,
        isIdentical: false,
        passwordChanged: true,
        duplicateCount: candidates.length,
        existing: publicExisting(candidates[0])
      };
    }

    return {
      isDuplicate: true,
      duplicateCount: candidates.length,
      existing: publicExisting(candidates[0])
    };
  } catch (error) {
    console.error('检查重复时出错:', error);
    return { isDuplicate: false };
  }
}

// 一键清理已有重复记录：只合并账号密码类型（同域名+同用户名保留更新时间最新的一条），
// 秘钥集合可能各存不同秘钥，永不自动删除，只报告组数。支持 dryRun 预览。
async function handleDedupePasswords(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), {
      status: 405,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  let dryRun = false;
  try {
    const body = await request.json();
    dryRun = !!(body && body.dryRun);
  } catch (e) { /* 无 body 按正式清理处理 */ }

  const userId = session.userId;
  const entries = await listAllPasswordEntries(userId, env);
  const groups = new Map();
  let secretDuplicateGroups = 0;
  const secretGroups = new Map();

  for (const entry of entries) {
    const key = identityKeyFor(entry);
    if (!key) continue;
    const map = entryTypeOf(entry) === 'secret' ? secretGroups : groups;
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(entry);
  }
  for (const list of secretGroups.values()) {
    if (list.length > 1) secretDuplicateGroups++;
  }

  const report = [];
  let removed = 0;
  for (const list of groups.values()) {
    if (list.length < 2) continue;
    const sorted = [...list].sort(byNewest);
    const kept = sorted[0];
    const duplicates = sorted.slice(1);
    report.push({
      siteName: kept.siteName || normalizeDomainFromUrl(kept.url),
      username: kept.username,
      domain: normalizeDomainFromUrl(kept.url || kept.siteName),
      keptId: kept.id,
      removedIds: duplicates.map(d => d.id)
    });
    if (!dryRun) {
      for (const dup of duplicates) {
        await env.PASSWORD_KV.delete(`password_${userId}_${dup.id}`);
        await env.PASSWORD_KV.delete(`password_history_${userId}_${dup.id}`);
      }
    }
    removed += duplicates.length;
  }

  return new Response(JSON.stringify({
    success: true,
    dryRun,
    removed,
    groups: report,
    secretDuplicateGroups,
    message: dryRun
      ? `预览：将合并 ${report.length} 组重复账号，删除 ${removed} 条多余记录（秘钥集合不自动删除）`
      : `已合并 ${report.length} 组重复账号，删除 ${removed} 条多余记录，每组保留更新时间最新的一条`
  }), {
    headers: { 'Content-Type': 'application/json', ...corsHeaders }
  });
}

// 账户去重检查API
async function handleCheckDuplicate(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const data = await request.json();
  const duplicateCheck = await checkForDuplicates(data, session.userId, env, true);
  return new Response(JSON.stringify(duplicateCheck), {
    headers: { 'Content-Type': 'application/json', ...corsHeaders }
  });
}

// 更新现有密码API
async function handleUpdateExistingPassword(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const { passwordId, newPassword } = await request.json();
  if (!passwordId || !newPassword) {
    return new Response(JSON.stringify({ error: '缺少 passwordId 或 newPassword' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
  const userId = session.userId;

  try {
    const existingPasswordData = await env.PASSWORD_KV.get(`password_${userId}_${passwordId}`);
    if (!existingPasswordData) {
      return new Response(JSON.stringify({ error: '密码不存在' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const existingPassword = JSON.parse(existingPasswordData);
    const oldPassword = existingPassword.password
      ? await decryptPassword(existingPassword.password, userId)
      : '';
    if (oldPassword === newPassword) {
      return new Response(JSON.stringify({
        success: true,
        unchanged: true,
        message: '密码未变化，无需更新'
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    if (existingPassword.password) {
      await savePasswordHistory(existingPassword, userId, env);
    }

    const updatedPassword = {
      ...existingPassword,
      password: await encryptPassword(String(newPassword), userId),
      updatedAt: new Date().toISOString(),
      updatedReason: 'password_change_detected'
    };

    await env.PASSWORD_KV.put(`password_${userId}_${passwordId}`, JSON.stringify(updatedPassword));

    return new Response(JSON.stringify({
      success: true,
      message: '密码已更新，旧密码已保存到历史记录'
    }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (error) {
    console.error('更新密码失败:', error);
    return new Response(JSON.stringify({
      error: '更新密码失败',
      message: error.message
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// 获取实际密码
async function getActualPassword(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const url = new URL(request.url);
  const pathParts = url.pathname.split('/');
  const id = pathParts[pathParts.length - 2];
  const userId = session.userId;

  try {
    const password = await env.PASSWORD_KV.get(`password_${userId}_${id}`);
    if (!password) {
      return new Response(JSON.stringify({ error: '未找到' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const passwordData = JSON.parse(password);
    const decryptedPassword = passwordData.password ? await decryptPassword(passwordData.password, userId) : '';
    // 二开：返回解密后的秘钥条目
    const decryptedSecrets = Array.isArray(passwordData.secrets)
      ? await decryptSecrets(passwordData.secrets, userId)
      : [];

    return new Response(JSON.stringify({ password: decryptedPassword, secrets: decryptedSecrets }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (error) {
    console.error('获取密码失败:', error);
    return new Response(JSON.stringify({ 
      error: '获取密码失败',
      message: error.message 
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// 分类管理 - 修正版本，支持从密码数据中自动提取分类
async function handleCategories(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const userId = session.userId;

  if (request.method === 'GET') {
    try {
      // 获取用户自定义分类
      const categoriesData = await env.PASSWORD_KV.get(`categories_${userId}`);
      let customCategories = categoriesData ? JSON.parse(categoriesData) : [];
      
      // 从密码数据中提取分类
      const passwordList = await env.PASSWORD_KV.list({ prefix: `password_${userId}_` });
      const extractedCategories = new Set();
      
      for (const key of passwordList.keys) {
        try {
          const data = await env.PASSWORD_KV.get(key.name);
          if (data) {
            const passwordData = JSON.parse(data);
            if (passwordData.category && passwordData.category.trim()) {
              extractedCategories.add(passwordData.category.trim());
            }
          }
        } catch (error) {
          console.error('解析密码数据失败:', error);
          continue;
        }
      }
      
      // 合并自定义分类和提取的分类
      const allCategories = [...new Set([...customCategories, ...extractedCategories])];
      allCategories.sort();
      
      return new Response(JSON.stringify(allCategories), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    } catch (error) {
      console.error('获取分类失败:', error);
      return new Response(JSON.stringify([]), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }
  }

  if (request.method === 'POST') {
    try {
      const { action, category } = await request.json();
      const categoriesData = await env.PASSWORD_KV.get(`categories_${userId}`);
      let categories = categoriesData ? JSON.parse(categoriesData) : [];

      if (action === 'add' && category && category.trim() && !categories.includes(category.trim())) {
        categories.push(category.trim());
        categories.sort();
        await env.PASSWORD_KV.put(`categories_${userId}`, JSON.stringify(categories));
      } else if (action === 'remove' && category) {
        categories = categories.filter(c => c !== category);
        await env.PASSWORD_KV.put(`categories_${userId}`, JSON.stringify(categories));
      }

      return new Response(JSON.stringify({ success: true, categories }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    } catch (error) {
      console.error('分类操作失败:', error);
      return new Response(JSON.stringify({ 
        error: '分类操作失败',
        message: error.message 
      }), {
        status: 500,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }
  }

  return new Response('Method not allowed', { status: 405, headers: corsHeaders });
}

// 密码生成器
async function handleGeneratePassword(request, env, corsHeaders) {
  const { length = 16, includeUppercase = true, includeLowercase = true, includeNumbers = true, includeSymbols = true } = await request.json();

  let charset = '';
  if (includeUppercase) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (includeLowercase) charset += 'abcdefghijklmnopqrstuvwxyz';
  if (includeNumbers) charset += '0123456789';
  if (includeSymbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';

  if (charset === '') {
    return new Response(JSON.stringify({ error: '至少选择一种字符类型' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  let password = '';
  const randomValues = crypto.getRandomValues(new Uint8Array(length));

  for (let i = 0; i < length; i++) {
    password += charset[randomValues[i] % charset.length];
  }

  return new Response(JSON.stringify({ password }), {
    headers: { 'Content-Type': 'application/json', ...corsHeaders }
  });
}

// 加密导出
async function handleEncryptedExport(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const { exportPassword } = await request.json();
  if (!exportPassword) {
    return new Response(JSON.stringify({ error: '需要导出密码' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const userId = session.userId;
  const list = await env.PASSWORD_KV.list({ prefix: `password_${userId}_` });
  const passwords = [];

  for (const key of list.keys) {
    const data = await env.PASSWORD_KV.get(key.name);
    if (data) {
      const passwordData = JSON.parse(data);
      passwordData.password = passwordData.password ? await decryptPassword(passwordData.password, userId) : '';
      if (Array.isArray(passwordData.secrets)) {
        passwordData.secrets = await decryptSecrets(passwordData.secrets, userId);
      }
      passwords.push(passwordData);
    }
  }

  const exportData = {
    exportDate: new Date().toISOString(),
    version: '1.1',
    encrypted: true,
    passwords: passwords
  };

  const encryptedData = await encryptExportData(JSON.stringify(exportData), exportPassword);

  return new Response(JSON.stringify({
    encrypted: true,
    data: encryptedData,
    exportDate: new Date().toISOString()
  }, null, 2), {
    headers: {
      'Content-Type': 'application/json',
      'Content-Disposition': 'attachment; filename="passwords-encrypted-export.json"',
      ...corsHeaders
    }
  });
}

// 加密导入
async function handleEncryptedImport(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const { encryptedData, importPassword } = await request.json();

  if (!encryptedData || !importPassword) {
    return new Response(JSON.stringify({ error: '缺少加密数据或密码' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  try {
    const decryptedText = await decryptExportData(encryptedData, importPassword);
    const importData = JSON.parse(decryptedText);

    const userId = session.userId;
    let imported = 0;
    let errors = 0;

    let duplicates = 0;
    for (const passwordData of importData.passwords || []) {
      try {
        const duplicateCheck = await checkForDuplicates(passwordData, userId, env, true);
        if (duplicateCheck.isDuplicate && duplicateCheck.isIdentical) {
          duplicates++;
          continue;
        }
        const newPassword = {
          ...passwordData,
          entryType: entryTypeOf(passwordData),
          id: await deterministicEntryId(userId, passwordData),
          userId: userId,
          importedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };
        newPassword.password = passwordData.password
          ? await encryptPassword(String(passwordData.password), userId)
          : '';
        if (Array.isArray(passwordData.secrets) && importData.version !== '1.0') {
          newPassword.secrets = await encryptSecrets(passwordData.secrets, userId);
        }
        await env.PASSWORD_KV.put(`password_${userId}_${newPassword.id}`, JSON.stringify(newPassword));
        imported++;
      } catch (error) {
        errors++;
      }
    }

    return new Response(JSON.stringify({ imported, errors, duplicates }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (error) {
    return new Response(JSON.stringify({ error: '解密失败，请检查密码' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// WebDAV处理 - 改进版
async function handleWebDAV(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const url = new URL(request.url);
  const action = url.pathname.split('/').pop();

  switch (action) {
    case 'config':
      return handleWebDAVConfig(request, env, corsHeaders, session);
    case 'test':
      return handleWebDAVTest(request, env, corsHeaders, session);
    case 'backup':
      return handleWebDAVBackup(request, env, corsHeaders, session);
    case 'restore':
      return handleWebDAVRestore(request, env, corsHeaders, session);
    case 'delete':
      return handleWebDAVDelete(request, env, corsHeaders, session);
    case 'list':
      return handleWebDAVList(request, env, corsHeaders, session);
    default:
      return new Response('Invalid action', { status: 400, headers: corsHeaders });
  }
}

// WebDAV配置管理
async function handleWebDAVConfig(request, env, corsHeaders, session) {
  const userId = session.userId;

  if (request.method === 'GET') {
    const config = await env.PASSWORD_KV.get(`webdav_config_${userId}`);
    if (config) {
      const decryptedConfig = JSON.parse(config);
      // 解密密码
      decryptedConfig.password = await decryptPassword(decryptedConfig.password, userId);
      return new Response(JSON.stringify(decryptedConfig), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }
    return new Response(JSON.stringify({}), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  if (request.method === 'POST') {
    const config = await request.json();
    // 加密密码
    config.password = await encryptPassword(config.password, userId);

    await env.PASSWORD_KV.put(`webdav_config_${userId}`, JSON.stringify(config));

    return new Response(JSON.stringify({ success: true }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  return new Response('Method not allowed', { status: 405, headers: corsHeaders });
}

// WebDAV测试连接
async function handleWebDAVTest(request, env, corsHeaders, session) {
  const { webdavUrl, username, password } = await request.json();

  if (!webdavUrl || !username || !password) {
    return new Response(JSON.stringify({ error: '请填写完整的WebDAV配置' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  try {
    // 测试连接 - 尝试获取根目录信息
    const testResponse = await fetch(webdavUrl, {
      method: 'PROPFIND',
      headers: {
        'Authorization': `Basic ${btoa(`${username}:${password}`)}`,
        'Depth': '0',
        'Content-Type': 'application/xml'
      },
      body: `<?xml version="1.0" encoding="utf-8" ?>
      <D:propfind xmlns:D="DAV:">
        <D:prop>
          <D:displayname/>
          <D:getcontentlength/>
          <D:getcontenttype/>
          <D:getlastmodified/>
          <D:resourcetype/>
        </D:prop>
      </D:propfind>`
    });

    if (testResponse.ok || testResponse.status === 207) { // 207 Multi-Status 也是成功
      return new Response(JSON.stringify({ 
        success: true, 
        message: 'WebDAV连接成功',
        status: testResponse.status
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    } else {
      throw new Error(`连接失败: HTTP ${testResponse.status}`);
    }
  } catch (error) {
    return new Response(JSON.stringify({
      success: false,
      error: `WebDAV连接失败: ${error.message}`
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// WebDAV加密备份
async function handleWebDAVBackup(request, env, corsHeaders, session) {
  const { backupPassword } = await request.json();

  if (!backupPassword) {
    return new Response(JSON.stringify({ error: '需要备份密码' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  try {
    // 获取WebDAV配置
    const userId = session.userId;
    const configData = await env.PASSWORD_KV.get(`webdav_config_${userId}`);
    if (!configData) {
      return new Response(JSON.stringify({ error: '请先配置WebDAV' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const config = JSON.parse(configData);
    config.password = await decryptPassword(config.password, userId);

    // 获取用户所有密码数据
    const list = await env.PASSWORD_KV.list({ prefix: `password_${userId}_` });
    const passwords = [];

    for (const key of list.keys) {
      const data = await env.PASSWORD_KV.get(key.name);
      if (data) {
        const passwordData = JSON.parse(data);
        passwordData.password = await decryptPassword(passwordData.password, userId);
        passwords.push(passwordData);
      }
    }

    const backupData = {
      backupDate: new Date().toISOString(),
      version: '1.1',
      encrypted: true,
      user: session.username,
      passwords: passwords
    };

    // 加密备份数据
    const encryptedData = await encryptExportData(JSON.stringify(backupData), backupPassword);
    const backupContent = JSON.stringify({
      encrypted: true,
      data: encryptedData,
      backupDate: new Date().toISOString()
    }, null, 2);

    const backupFilename = `password-backup-${new Date().toISOString().split('T')[0]}.json`;

    // 上传到WebDAV
    const uploadUrl = `${config.webdavUrl.replace(/\/$/, '')}/${backupFilename}`;
    const uploadResponse = await fetch(uploadUrl, {
      method: 'PUT',
      headers: {
        'Authorization': `Basic ${btoa(`${config.username}:${config.password}`)}`,
        'Content-Type': 'application/json'
      },
      body: backupContent
    });

    if (uploadResponse.ok) {
      return new Response(JSON.stringify({ 
        success: true, 
        message: '加密备份成功',
        filename: backupFilename
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    } else {
      throw new Error(`Upload failed: ${uploadResponse.status}`);
    }
  } catch (error) {
    return new Response(JSON.stringify({
      error: `备份失败: ${error.message}`
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// WebDAV加密恢复
async function handleWebDAVRestore(request, env, corsHeaders, session) {
  const { filename, restorePassword } = await request.json();

  if (!filename || !restorePassword) {
    return new Response(JSON.stringify({ error: '缺少文件名或恢复密码' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  try {
    const userId = session.userId;
    const configData = await env.PASSWORD_KV.get(`webdav_config_${userId}`);
    if (!configData) {
      return new Response(JSON.stringify({ error: '请先配置WebDAV' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const config = JSON.parse(configData);
    config.password = await decryptPassword(config.password, userId);

    // 从WebDAV下载备份文件
    const downloadUrl = `${config.webdavUrl.replace(/\/$/, '')}/${filename}`;
    const downloadResponse = await fetch(downloadUrl, {
      headers: {
        'Authorization': `Basic ${btoa(`${config.username}:${config.password}`)}`,
      }
    });

    if (!downloadResponse.ok) {
      throw new Error(`Download failed: ${downloadResponse.status}`);
    }

    const encryptedBackup = await downloadResponse.json();

    // 解密备份数据
    const decryptedText = await decryptExportData(encryptedBackup.data, restorePassword);
    const backupData = JSON.parse(decryptedText);

    let imported = 0;
    let errors = 0;
    let duplicates = 0;

    for (const passwordData of backupData.passwords || []) {
      try {
        // 检查是否存在重复（包括密码检查）
        const duplicateCheck = await checkForDuplicates(passwordData, userId, env, true);
        
        if (duplicateCheck.isDuplicate && duplicateCheck.isIdentical) {
          // 完全相同的记录，跳过
          duplicates++;
          continue;
        }
        
        const newPassword = {
          ...passwordData,
          entryType: entryTypeOf(passwordData),
          id: await deterministicEntryId(userId, passwordData),
          userId: userId,
          restoredAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };

        newPassword.password = passwordData.password
          ? await encryptPassword(String(passwordData.password), userId)
          : '';
        if (Array.isArray(passwordData.secrets) && backupData.version !== '1.0') {
          newPassword.secrets = await encryptSecrets(passwordData.secrets, userId);
        }
        await env.PASSWORD_KV.put(`password_${userId}_${newPassword.id}`, JSON.stringify(newPassword));
        imported++;
      } catch (error) {
        errors++;
      }
    }

    return new Response(JSON.stringify({ 
      success: true, 
      imported, 
      errors,
      duplicates,
      message: `恢复完成：成功 ${imported} 条，跳过重复 ${duplicates} 条，失败 ${errors} 条`
    }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (error) {
    return new Response(JSON.stringify({
      error: `恢复失败: ${error.message}`
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// WebDAV删除
async function handleWebDAVDelete(request, env, corsHeaders, session) {
  const { filename } = await request.json();

  if (!filename) {
    return new Response(JSON.stringify({ error: '缺少文件名' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  try {
    const userId = session.userId;
    const configData = await env.PASSWORD_KV.get(`webdav_config_${userId}`);
    if (!configData) {
      return new Response(JSON.stringify({ error: '请先配置WebDAV' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const config = JSON.parse(configData);
    config.password = await decryptPassword(config.password, userId);

    const deleteUrl = `${config.webdavUrl.replace(/\/$/, '')}/${filename}`;
    const deleteResponse = await fetch(deleteUrl, {
      method: 'DELETE',
      headers: {
        'Authorization': `Basic ${btoa(`${config.username}:${config.password}`)}`,
      }
    });

    if (deleteResponse.ok) {
      return new Response(JSON.stringify({ 
        success: true, 
        message: '删除成功' 
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    } else {
      throw new Error(`Delete failed: ${deleteResponse.status}`);
    }
  } catch (error) {
    return new Response(JSON.stringify({
      error: `删除失败: ${error.message}`
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// WebDAV列表
async function handleWebDAVList(request, env, corsHeaders, session) {
  try {
    const userId = session.userId;
    const configData = await env.PASSWORD_KV.get(`webdav_config_${userId}`);
    if (!configData) {
      return new Response(JSON.stringify({ error: '请先配置WebDAV' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const config = JSON.parse(configData);
    config.password = await decryptPassword(config.password, userId);

    const listResponse = await fetch(config.webdavUrl, {
      method: 'PROPFIND',
      headers: {
        'Authorization': `Basic ${btoa(`${config.username}:${config.password}`)}`,
        'Depth': '1'
      }
    });

    if (listResponse.ok) {
      const xmlText = await listResponse.text();
      const files = [];
      const regex = /<d:href>([^<]+\.json)<\/d:href>/g;
      let match;
      
      while ((match = regex.exec(xmlText)) !== null) {
        const filename = match[1].split('/').pop();
        if (filename.includes('password-backup')) {
          files.push(filename);
        }
      }
      
      return new Response(JSON.stringify({ 
        success: true, 
        files 
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    } else {
      throw new Error(`List failed: ${listResponse.status}`);
    }
  } catch (error) {
    return new Response(JSON.stringify({
      error: `获取文件列表失败: ${error.message}`
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// 登录检测API：自动保存入口。
// checkOnly/preCheck/dryRun=true 时只检查不落库——客户端在输入过程中的预检查
// 绝不能把半截密码存进去。正式保存用确定性 ID，重复/并发提交只会落到同一条。
async function handleDetectLogin(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const body = await request.json();
  const url = String(body.url || '').trim();
  const username = String(body.username || '').trim();
  const password = body.password;
  const checkOnly = !!(body.checkOnly || body.preCheck || body.dryRun);
  const domain = normalizeDomainFromUrl(url);
  if (!domain || !username || !password) {
    return new Response(JSON.stringify({ error: '缺少 url、username 或 password' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  try {
    const userId = session.userId;
    // 带用户名的秘钥集合也算该平台的已有账号，避免另建一条账号密码记录。
    const duplicateCheck = await checkForDuplicates(
      { url, username, password }, userId, env, true, { includeSecret: true }
    );

    if (duplicateCheck.isDuplicate && duplicateCheck.isIdentical) {
      return new Response(JSON.stringify({
        exists: true,
        identical: true,
        saved: false,
        existing: duplicateCheck.existing,
        password: duplicateCheck.existing,
        message: '账户已存在且密码相同'
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }
    if (duplicateCheck.isDuplicate && duplicateCheck.passwordChanged) {
      return new Response(JSON.stringify({
        exists: true,
        passwordChanged: true,
        saved: false,
        existing: duplicateCheck.existing,
        message: '检测到相同账号的密码变更，是否更新现有账户的密码？',
        updateAction: 'update_password',
        shouldUpdate: true
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }
    if (checkOnly) {
      return new Response(JSON.stringify({
        exists: false,
        saved: false,
        wouldSave: true,
        message: '新账户，确认登录成功后保存'
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const entry = { entryType: 'password', url, username };
    let id = await deterministicEntryId(userId, entry);
    const sameKeyData = await env.PASSWORD_KV.get(`password_${userId}_${id}`);
    if (sameKeyData) {
      // KV 列表还没扫到刚写入的记录时，直接按确定性 key 兜底判断。
      try {
        const sameKeyEntry = JSON.parse(sameKeyData);
        if (identityKeyFor(sameKeyEntry) === identityKeyFor(entry)) {
          const existingPassword = sameKeyEntry.password
            ? await decryptPassword(sameKeyEntry.password, userId)
            : '';
          const identical = existingPassword === password;
          return new Response(JSON.stringify({
            exists: true,
            identical,
            passwordChanged: !identical,
            saved: false,
            shouldUpdate: !identical,
            existing: publicExisting(sameKeyEntry),
            message: identical ? '账户已存在且密码相同' : '检测到相同账号的密码变更，是否更新现有账户的密码？'
          }), {
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
          });
        }
        id = generateId();
      } catch (e) {
        id = generateId();
      }
    }

    const now = new Date().toISOString();
    const newPassword = {
      id,
      userId,
      entryType: 'password',
      siteName: domain,
      username,
      password: await encryptPassword(String(password), userId),
      url,
      category: '自动保存',
      notes: '由浏览器扩展自动保存',
      createdAt: now,
      updatedAt: now
    };
    await env.PASSWORD_KV.put(`password_${userId}_${id}`, JSON.stringify(newPassword));

    return new Response(JSON.stringify({
      exists: false,
      saved: true,
      password: publicExisting(newPassword),
      message: '新账户已自动保存'
    }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (error) {
    return new Response(JSON.stringify({
      error: `处理失败: ${error.message}`
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// 自动填充API：同一账号只返回一条（已有重复时取最新），域名按边界匹配，
// 带用户名+密码的秘钥集合也可以填充平台登录信息；纯秘钥集合不参与填充。
async function handleAutoFill(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) {
    return new Response(JSON.stringify({ error: '未授权' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  const { url } = await request.json();
  const domain = normalizeDomainFromUrl(url);
  if (!domain) {
    return new Response(JSON.stringify({ error: '缺少 url', matches: [], total: 0 }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  try {
    const userId = session.userId;
    const entries = await listAllPasswordEntries(userId, env);
    const byIdentity = new Map();

    for (const passwordData of entries) {
      if (!passwordData.username || !passwordData.password) continue;
      const savedDomain = normalizeDomainFromUrl(passwordData.url);
      let matchType = '';
      let matchScore = 0;
      if (savedDomain && savedDomain === domain) {
        matchType = 'exact';
        matchScore = 100;
      } else if (savedDomain && (domain.endsWith('.' + savedDomain) || savedDomain.endsWith('.' + domain))) {
        matchType = 'subdomain';
        matchScore = 80;
      } else if (!savedDomain && normalizeDomainFromUrl(passwordData.siteName) === domain) {
        matchType = 'sitename';
        matchScore = 60;
      } else {
        continue;
      }

      const decryptedPassword = await decryptPassword(passwordData.password, userId);
      if (!decryptedPassword) continue;
      const match = {
        id: passwordData.id,
        entryType: entryTypeOf(passwordData),
        siteName: passwordData.siteName,
        username: passwordData.username,
        password: decryptedPassword,
        url: passwordData.url,
        category: passwordData.category,
        notes: passwordData.notes,
        matchType,
        matchScore,
        createdAt: passwordData.createdAt,
        updatedAt: passwordData.updatedAt
      };
      // 同域名+同用户名去重：分数高者优先，同分取更新时间最新的一条。
      const key = (savedDomain || domain) + '|' + normalizeUsername(passwordData.username);
      const prev = byIdentity.get(key);
      if (!prev || match.matchScore > prev.matchScore ||
          (match.matchScore === prev.matchScore && byNewest(match, prev) < 0)) {
        byIdentity.set(key, match);
      }
    }

    const matches = [...byIdentity.values()].sort((a, b) =>
      b.matchScore - a.matchScore || byNewest(a, b)
    );

    return new Response(JSON.stringify({
      matches,
      total: matches.length,
      exactMatches: matches.filter(m => m.matchType === 'exact').length,
      subdomainMatches: matches.filter(m => m.matchType === 'subdomain').length,
      sitenameMatches: matches.filter(m => m.matchType === 'sitename').length
    }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (error) {
    console.error('Auto-fill error:', error);
    return new Response(JSON.stringify({
      error: `查询失败: ${error.message}`,
      matches: [],
      total: 0
    }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
}

// 工具函数
async function verifySession(request, env) {
  const token = request.headers.get('Authorization')?.replace('Bearer ', '');
  if (token) {
    const session = await env.PASSWORD_KV.get(`session_${token}`);
    if (session) {
      const userData = JSON.parse(session);
      // 检查用户授权
      if (env.OAUTH_ID && userData.userId !== env.OAUTH_ID) {
        return null;
      }
      return userData;
    }
  }

  // 秘钥密码直连 API：AI / 扩展 / 油猴脚本带 X-API-Password 头即可
  // 读写同一账号数据，无需先换会话令牌。失败计入登录限流。
  const apiPassword = request.headers.get('X-API-Password');
  if (apiPassword) {
    const masterUserId = await resolveMasterUserId(env);
    if (masterUserId) {
      const record = await getMasterAuthRecord(env, masterUserId);
      if (record) {
        const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
        if (await isMasterLoginLocked(env, masterUserId, ip)) return null;
        if (await verifyMasterPassword(apiPassword, record)) {
          await clearMasterLoginFails(env, masterUserId, ip);
          return masterSessionUser(record, masterUserId, 'api-password');
        }
        await recordMasterLoginFail(env, masterUserId, ip);
      }
    }
  }
  return null;
}

// ===== 秘钥密码（主密码）=====
// 用途：OAuth 账号哪天登不了时，凭秘钥密码仍可登录同一账号管理全部
// 数据；AI / 扩展 / 油猴脚本也可凭它调用 API 读写。
// 存储：KV master_auth_<userId> 只存 PBKDF2 哈希 + 盐 + 资料快照，
// 不存明文。登录失败按 IP 限流（5 次锁 15 分钟）。
const MASTER_PBKDF2_ITERATIONS = 100000;
const MASTER_MIN_LENGTH = 10;

function bytesToBase64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}
function base64ToBytes(b64) {
  return new Uint8Array(atob(b64).split('').map(c => c.charCodeAt(0)));
}

async function hashMasterPassword(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' }, key, 256);
  return new Uint8Array(bits);
}

async function verifyMasterPassword(password, record) {
  if (!password || !record || !record.salt || !record.hash) return false;
  const actual = await hashMasterPassword(
    password, base64ToBytes(record.salt), record.iterations || MASTER_PBKDF2_ITERATIONS);
  const expected = base64ToBytes(record.hash);
  if (actual.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];
  return diff === 0;
}

async function getMasterAuthRecord(env, userId) {
  const raw = await env.PASSWORD_KV.get(`master_auth_${userId}`);
  return raw ? JSON.parse(raw) : null;
}

// 秘钥密码登录要定位账号：优先 OAUTH_ID 配置；没配时若 KV 里只有
// 一条 master_auth 记录（单人使用场景），就用那一条的 userId。
async function resolveMasterUserId(env) {
  if (env.OAUTH_ID) return env.OAUTH_ID.toString();
  const list = await env.PASSWORD_KV.list({ prefix: 'master_auth_' });
  if (list.keys.length === 1) {
    return list.keys[0].name.slice('master_auth_'.length);
  }
  return null;
}

function masterSessionUser(record, userId, authMethod) {
  return {
    userId: userId.toString(),
    username: record.username || '',
    nickname: record.nickname || record.username || '',
    email: record.email || '',
    avatar: record.avatar || 'https://yanxuan.nosdn.127.net/233a2a8170847d3287ec058c51cf60a9.jpg',
    loginAt: new Date().toISOString(),
    authMethod
  };
}

async function masterFailKey(env, userId, ip) {
  const digest = await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(`${userId}|${ip}`));
  const hex = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
  return `master_fail_${hex.slice(0, 32)}`;
}

async function isMasterLoginLocked(env, userId, ip) {
  const raw = await env.PASSWORD_KV.get(await masterFailKey(env, userId, ip));
  if (!raw) return false;
  const data = JSON.parse(raw);
  return !!(data.lockedUntil && Date.now() < data.lockedUntil);
}

async function recordMasterLoginFail(env, userId, ip) {
  const key = await masterFailKey(env, userId, ip);
  const raw = await env.PASSWORD_KV.get(key);
  const now = Date.now();
  let data = raw ? JSON.parse(raw) : { count: 0, firstAt: now };
  if (now - data.firstAt > 15 * 60 * 1000) data = { count: 0, firstAt: now };
  data.count += 1;
  if (data.count >= 5) data.lockedUntil = now + 15 * 60 * 1000;
  await env.PASSWORD_KV.put(key, JSON.stringify(data), { expirationTtl: 1800 });
  return data;
}

async function clearMasterLoginFails(env, userId, ip) {
  await env.PASSWORD_KV.delete(await masterFailKey(env, userId, ip));
}

function jsonResponse(data, status, corsHeaders) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders }
  });
}

// POST /api/master-password/set  登录状态下设置/修改秘钥密码
// 已设置过时：OAuth 登录会话可直接改；秘钥密码会话必须带 currentPassword。
async function handleMasterPasswordSet(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) return jsonResponse({ error: '未授权' }, 401, corsHeaders);
  let body;
  try { body = await request.json(); } catch (e) { body = {}; }
  const password = typeof body.password === 'string' ? body.password : '';
  if (password.length < MASTER_MIN_LENGTH) {
    return jsonResponse({ error: '秘钥密码至少 ' + MASTER_MIN_LENGTH + ' 位，建议 12 位以上并混用大小写、数字和符号' }, 400, corsHeaders);
  }
  const existing = await getMasterAuthRecord(env, session.userId);
  if (existing && session.authMethod && session.authMethod !== 'oauth') {
    const ok = await verifyMasterPassword(body.currentPassword || '', existing);
    if (!ok) return jsonResponse({ error: '当前秘钥密码不正确' }, 403, corsHeaders);
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashMasterPassword(password, salt, MASTER_PBKDF2_ITERATIONS);
  const now = new Date().toISOString();
  const record = {
    salt: bytesToBase64(salt),
    hash: bytesToBase64(hash),
    iterations: MASTER_PBKDF2_ITERATIONS,
    username: session.username || '',
    nickname: session.nickname || '',
    email: session.email || '',
    avatar: session.avatar || '',
    createdAt: existing ? existing.createdAt : now,
    updatedAt: now
  };
  await env.PASSWORD_KV.put(`master_auth_${session.userId}`, JSON.stringify(record));
  return jsonResponse({ success: true, updatedAt: now }, 200, corsHeaders);
}

// POST /api/master-password/login  凭秘钥密码登录，返回会话令牌（7 天）
async function handleMasterPasswordLogin(request, env, corsHeaders) {
  let body;
  try { body = await request.json(); } catch (e) { body = {}; }
  const password = typeof body.password === 'string' ? body.password : '';
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const masterUserId = await resolveMasterUserId(env);
  if (!masterUserId) {
    return jsonResponse({ error: '尚未设置秘钥密码，请先用 OAuth 登录后在云备份页设置' }, 404, corsHeaders);
  }
  if (await isMasterLoginLocked(env, masterUserId, ip)) {
    return jsonResponse({ error: '尝试次数过多，请 15 分钟后再试' }, 429, corsHeaders);
  }
  const record = await getMasterAuthRecord(env, masterUserId);
  if (!record) {
    return jsonResponse({ error: '尚未设置秘钥密码，请先用 OAuth 登录后在云备份页设置' }, 404, corsHeaders);
  }
  if (!password || !(await verifyMasterPassword(password, record))) {
    const fail = await recordMasterLoginFail(env, masterUserId, ip);
    if (fail.lockedUntil && Date.now() < fail.lockedUntil) {
      return jsonResponse({ error: '尝试次数过多，请 15 分钟后再试' }, 429, corsHeaders);
    }
    return jsonResponse({ error: '秘钥密码不正确' }, 401, corsHeaders);
  }
  await clearMasterLoginFails(env, masterUserId, ip);
  const sessionToken = generateRandomString(64);
  const userSession = masterSessionUser(record, masterUserId, 'master-password');
  await env.PASSWORD_KV.put(`session_${sessionToken}`, JSON.stringify(userSession), {
    expirationTtl: 86400 * 7
  });
  return jsonResponse({ success: true, token: sessionToken, sessionToken, user: userSession }, 200, corsHeaders);
}

// GET /api/master-password/status  登录状态下查是否已设置
async function handleMasterPasswordStatus(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) return jsonResponse({ error: '未授权' }, 401, corsHeaders);
  const record = await getMasterAuthRecord(env, session.userId);
  return jsonResponse({
    set: !!record,
    updatedAt: record ? record.updatedAt : null,
    authMethod: session.authMethod || 'oauth'
  }, 200, corsHeaders);
}

// DELETE /api/master-password  吊销秘钥密码（OAuth 会话或带 currentPassword）
async function handleMasterPasswordDelete(request, env, corsHeaders) {
  const session = await verifySession(request, env);
  if (!session) return jsonResponse({ error: '未授权' }, 401, corsHeaders);
  const existing = await getMasterAuthRecord(env, session.userId);
  if (!existing) return jsonResponse({ success: true, set: false }, 200, corsHeaders);
  if (session.authMethod && session.authMethod !== 'oauth') {
    let body;
    try { body = await request.json(); } catch (e) { body = {}; }
    const ok = await verifyMasterPassword(body.currentPassword || '', existing);
    if (!ok) return jsonResponse({ error: '当前秘钥密码不正确' }, 403, corsHeaders);
  }
  await env.PASSWORD_KV.delete(`master_auth_${session.userId}`);
  return jsonResponse({ success: true, set: false }, 200, corsHeaders);
}


async function encryptPassword(password, userId) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(userId.slice(0, 32).padEnd(32, '0')),
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(password)
  );

  return btoa(String.fromCharCode(...iv) + String.fromCharCode(...new Uint8Array(encrypted)));
}

async function decryptPassword(encryptedPassword, userId) {
  try {
    const data = atob(encryptedPassword);
    const iv = new Uint8Array(data.slice(0, 12).split('').map(c => c.charCodeAt(0)));
    const encrypted = new Uint8Array(data.slice(12).split('').map(c => c.charCodeAt(0)));

    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(userId.slice(0, 32).padEnd(32, '0')),
      { name: 'AES-GCM' },
      false,
      ['decrypt']
    );

    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      encrypted
    );

    return new TextDecoder().decode(decrypted);
  } catch (error) {
    return encryptedPassword;
  }
}

// 二开：批量加密/解密秘钥条目的 value（复用与主密码相同的 AES-GCM 方案）
async function encryptSecrets(secrets, userId) {
  if (!Array.isArray(secrets)) return secrets;
  const result = [];
  for (const s of secrets) {
    result.push({
      ...s,
      id: s.id || generateId(),
      value: s.value ? await encryptPassword(String(s.value), userId) : ''
    });
  }
  return result;
}

async function decryptSecrets(secrets, userId) {
  if (!Array.isArray(secrets)) return secrets;
  const result = [];
  for (const s of secrets) {
    result.push({
      ...s,
      value: s.value ? await decryptPassword(s.value, userId) : ''
    });
  }
  return result;
}

async function encryptExportData(data, password) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password.slice(0, 32).padEnd(32, '0')),
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(data)
  );

  return btoa(String.fromCharCode(...iv) + String.fromCharCode(...new Uint8Array(encrypted)));
}

async function decryptExportData(encryptedData, password) {
  const data = atob(encryptedData);
  const iv = new Uint8Array(data.slice(0, 12).split('').map(c => c.charCodeAt(0)));
  const encrypted = new Uint8Array(data.slice(12).split('').map(c => c.charCodeAt(0)));

  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password.slice(0, 32).padEnd(32, '0')),
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );

  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    encrypted
  );

  return new TextDecoder().decode(decrypted);
}

function generateRandomString(length) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let result = '';
  const randomValues = crypto.getRandomValues(new Uint8Array(length));

  for (let i = 0; i < length; i++) {
    result += chars[randomValues[i] % chars.length];
  }

  return result;
}

function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).substr(2);
}

// HTML 外壳与 ETag 只构建一次并缓存在模块变量里，避免每次请求重拼整页
let cachedHTML = null;
let cachedHTMLETag = null;
async function getHTMLETag(html) {
  if (!cachedHTMLETag) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(html));
    cachedHTMLETag = '"' + Array.from(new Uint8Array(digest))
      .map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 32) + '"';
  }
  return cachedHTMLETag;
}

// HTML5界面 - 修正版本，添加分类管理功能，优化编辑功能
function getHTML5() {
  if (cachedHTML) return cachedHTML;
  cachedHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>🔐 密码管理器 Pro</title>
    <link rel="icon" href="data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><text y=%22.9em%22 font-size=%2290%22>🔐</text></svg>">
    <link rel="preconnect" href="https://cdnjs.cloudflare.com" crossorigin>
    <link rel="preload" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" as="style" onload="this.onload=null;this.rel='stylesheet'">
    <noscript><link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet"></noscript>

    <style>
        :root {
            --primary-color: #6366f1;
            --primary-dark: #4f46e5;
            --secondary-color: #8b5cf6;
            --success-color: #10b981;
            --warning-color: #f59e0b;
            --danger-color: #ef4444;
            --info-color: #3b82f6;
            --dark-color: #1f2937;
            --light-color: #f8fafc;
            --border-color: #e5e7eb;
            --text-primary: #111827;
            --text-secondary: #6b7280;
            --text-muted: #9ca3af;
            --background-gradient: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            --card-background: rgba(255, 255, 255, 0.95);
            --shadow-sm: 0 1px 2px 0 rgba(0, 0, 0, 0.05);
            --shadow-md: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
            --shadow-lg: 0 10px 15px -3px rgba(0, 0, 0, 0.1);
            --shadow-xl: 0 20px 25px -5px rgba(0, 0, 0, 0.1);
            --border-radius-sm: 8px;
            --border-radius-md: 12px;
            --border-radius-lg: 16px;
            --border-radius-xl: 20px;
            --border-radius-2xl: 24px;
            --transition-fast: 0.15s ease;
            --transition-normal: 0.3s ease;
            --transition-slow: 0.5s ease;
        }

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: var(--background-gradient);
            min-height: 100vh;
            color: var(--text-primary);
            line-height: 1.6;
        }

        .particles {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            pointer-events: none;
            z-index: -1;
            overflow: hidden;
        }

        .particle {
            position: absolute;
            background: rgba(255, 255, 255, 0.1);
            border-radius: 50%;
            animation: float 20s infinite linear;
        }

        @keyframes float {
            0% {
                transform: translateY(100vh) rotate(0deg);
                opacity: 0;
            }
            10% {
                opacity: 1;
            }
            90% {
                opacity: 1;
            }
            100% {
                transform: translateY(-100px) rotate(360deg);
                opacity: 0;
            }
        }

        /* 登录界面 */
        .auth-section {
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            padding: 1.25rem;
        }

        .auth-card {
            background: var(--card-background);
            backdrop-filter: blur(20px);
            padding: 3rem 2.5rem;
            border-radius: var(--border-radius-2xl);
            box-shadow: var(--shadow-xl);
            text-align: center;
            max-width: 28rem;
            width: 100%;
            border: 1px solid rgba(255, 255, 255, 0.2);
        }

        .github-link {
            margin-top: 20px;
            text-align: center;
        }
        
        .github-link a {
            color: #666;
            text-decoration: none;
            font-size: 14px;
            display: inline-flex;
            align-items: center;
            gap: 8px;
            transition: color 0.3s ease;
        }
        
        .github-link a:hover {
            color: #333;
        }
        
        .github-link i {
            font-size: 16px;
        }

        .auth-card .logo {
            font-size: 4rem;
            margin-bottom: 1.5rem;
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        .auth-card h1 {
            color: var(--text-primary);
            margin-bottom: 0.75rem;
            font-size: 2rem;
            font-weight: 700;
        }

        .auth-card p {
            color: var(--text-secondary);
            margin-bottom: 2.5rem;
            font-size: 1rem;
        }

        /* 主应用容器 */
        .app-container {
            max-width: 87.5rem;
            margin: 0 auto;
            padding: 1.25rem;
        }

        /* 头部区域 */
        .app-header {
            background: var(--card-background);
            backdrop-filter: blur(20px);
            padding: 1.5rem;
            border-radius: var(--border-radius-xl);
            box-shadow: var(--shadow-lg);
            margin-bottom: 1.875rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border: 1px solid rgba(255, 255, 255, 0.2);
        }

        .user-profile {
            display: flex;
            align-items: center;
            gap: 1rem;
        }

        .user-avatar {
            width: 3.5rem;
            height: 3.5rem;
            border-radius: 50%;
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-weight: bold;
            font-size: 1.25rem;
            overflow: hidden;
            box-shadow: var(--shadow-md);
        }

        .user-avatar img {
            width: 100%;
            height: 100%;
            object-fit: cover;
        }

        .user-info h2 {
            color: var(--text-primary);
            margin-bottom: 0.25rem;
            font-size: 1.125rem;
            font-weight: 600;
        }

        .user-info p {
            color: var(--text-secondary);
            font-size: 0.875rem;
        }

        .header-actions {
            display: flex;
            gap: 0.75rem;
            flex-wrap: wrap;
        }

        /* 按钮组件 */
        .btn {
            padding: 0.75rem 1.5rem;
            border: none;
            border-radius: 50px;
            font-size: 1rem;
            font-weight: 600;
            cursor: pointer;
            transition: all var(--transition-normal);
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            text-decoration: none;
            box-shadow: var(--shadow-sm);
            white-space: nowrap;
        }

        .btn:hover {
            transform: translateY(-2px);
            box-shadow: var(--shadow-md);
        }

        .btn:disabled {
            opacity: 0.5;
            cursor: not-allowed;
            transform: none;
        }

        .btn-primary {
            background: linear-gradient(135deg, var(--primary-color), var(--primary-dark));
            color: white;
        }

        .btn-secondary {
            background: #f1f5f9;
            color: var(--text-primary);
        }

        .btn-danger {
            background: linear-gradient(135deg, var(--danger-color), #dc2626);
            color: white;
        }

        .btn-success {
            background: linear-gradient(135deg, var(--success-color), #059669);
            color: white;
        }

        .btn-warning {
            background: linear-gradient(135deg, var(--warning-color), #d97706);
            color: white;
        }

        .btn-info {
            background: linear-gradient(135deg, var(--info-color), #2563eb);
            color: white;
        }

        .btn-sm {
            padding: 0.5rem 1rem;
            font-size: 0.875rem;
        }

        .btn-lg {
            padding: 1rem 2rem;
            font-size: 1.125rem;
        }

        /* 导航标签 */
        .nav-tabs {
            display: flex;
            background: var(--card-background);
            border-radius: var(--border-radius-xl);
            padding: 0.5rem;
            margin-bottom: 1.5rem;
            box-shadow: var(--shadow-lg);
            border: 1px solid rgba(255, 255, 255, 0.2);
        }

        .nav-tab {
            flex: 1;
            padding: 1rem;
            text-align: center;
            border-radius: var(--border-radius-lg);
            cursor: pointer;
            transition: all var(--transition-normal);
            font-weight: 600;
            color: var(--text-secondary);
        }

        .nav-tab.active {
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            color: white;
            box-shadow: var(--shadow-md);
        }

        .nav-tab:hover:not(.active) {
            background: rgba(99, 102, 241, 0.1);
            color: var(--primary-color);
        }

        /* 内容区域 */
        .tab-content {
            display: none;
        }

        .tab-content.active {
            display: block;
        }

        /* 工具栏 */
        .toolbar {
            background: var(--card-background);
            backdrop-filter: blur(20px);
            padding: 1.5rem;
            border-radius: var(--border-radius-xl);
            box-shadow: var(--shadow-lg);
            margin-bottom: 1.875rem;
            display: flex;
            flex-wrap: wrap;
            gap: 1rem;
            align-items: center;
            border: 1px solid rgba(255, 255, 255, 0.2);
        }

        .search-container {
            flex: 1;
            min-width: 18.75rem;
            position: relative;
        }

        .search-input {
            width: 100%;
            padding: 0.875rem 1rem 0.875rem 3rem;
            border: 2px solid var(--border-color);
            border-radius: 50px;
            font-size: 1rem;
            transition: all var(--transition-normal);
            background: rgba(255, 255, 255, 0.8);
        }

        .search-input:focus {
            outline: none;
            border-color: var(--primary-color);
            box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.1);
        }

        .search-icon {
            position: absolute;
            left: 1rem;
            top: 50%;
            transform: translateY(-50%);
            color: var(--text-secondary);
            font-size: 1.125rem;
        }

        .filter-select {
            padding: 0.875rem 1.25rem;
            border: 2px solid var(--border-color);
            border-radius: 50px;
            font-size: 1rem;
            background: rgba(255, 255, 255, 0.8);
            cursor: pointer;
            transition: all var(--transition-normal);
        }

        .filter-select:focus {
            outline: none;
            border-color: var(--primary-color);
        }

        /* 密码网格 */
        .passwords-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(23.75rem, 1fr));
            gap: 1.5rem;
        }

        /* 密码卡片 */
        .password-card {
            background: var(--card-background);
            backdrop-filter: blur(20px);
            border-radius: var(--border-radius-xl);
            padding: 1.75rem;
            box-shadow: var(--shadow-lg);
            transition: all var(--transition-normal);
            position: relative;
            border: 1px solid rgba(255, 255, 255, 0.2);
            overflow: hidden;
        }

        .password-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 4px;
            background: linear-gradient(90deg, var(--primary-color), var(--secondary-color));
        }

        /* 二开：记录类型切换器 */
        .entry-type-switch {
            display: flex;
            gap: 0.5rem;
            padding: 0.35rem;
            background: rgba(99, 102, 241, 0.08);
            border-radius: 12px;
            margin-bottom: 1.5rem;
        }
        .entry-type-btn {
            flex: 1;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
            padding: 0.7rem 1rem;
            border: none;
            border-radius: 9px;
            background: transparent;
            color: var(--text-secondary);
            font-size: 0.95rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s ease;
        }
        .entry-type-btn:hover { color: var(--primary-color); }
        .entry-type-btn.active {
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            color: #fff;
            box-shadow: var(--shadow-md);
        }

        /* 二开：秘钥行编辑区 */
        .secrets-editor { margin-bottom: 1.25rem; }
        .secrets-editor-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 0.75rem;
        }
        .secrets-editor-header label {
            font-weight: 600;
            color: var(--text-primary);
            font-size: 0.95rem;
        }
        .secret-row {
            display: grid;
            grid-template-columns: 1fr 1.4fr auto;
            gap: 0.6rem;
            align-items: center;
            padding: 0.6rem;
            background: rgba(255, 255, 255, 0.7);
            border: 1px solid rgba(99, 102, 241, 0.15);
            border-radius: 10px;
            margin-bottom: 0.6rem;
        }
        .secret-row input.form-control { margin: 0; }
        .secret-row .remove-secret {
            flex: 0 0 auto;
            width: 2.4rem;
            height: 2.4rem;
            display: flex;
            align-items: center;
            justify-content: center;
            border: none;
            border-radius: 8px;
            background: rgba(239, 68, 68, 0.1);
            color: var(--danger-color);
            cursor: pointer;
            transition: all 0.2s ease;
        }
        .secret-row .remove-secret:hover { background: var(--danger-color); color: #fff; }
        .secrets-empty-tip {
            font-size: 0.85rem;
            color: var(--text-secondary);
            padding: 0.5rem 0;
        }

        /* 二开：卡片内秘钥条目展示 */
        .secret-entry {
            display: flex;
            align-items: center;
            gap: 0.5rem;
            padding: 0.55rem 0.7rem;
            background: rgba(99, 102, 241, 0.06);
            border-radius: 8px;
            margin-bottom: 0.5rem;
        }
        .secret-entry-info { flex: 1; min-width: 0; }
        .secret-entry-label {
            font-size: 0.78rem;
            color: var(--text-secondary);
            margin-bottom: 0.15rem;
        }
        .secret-entry-value {
            font-family: 'Courier New', monospace;
            font-size: 0.9rem;
            color: var(--text-primary);
            word-break: break-all;
            overflow-wrap: anywhere;
        }
        .secret-entry-actions { display: flex; gap: 0.3rem; flex: 0 0 auto; }
        .secret-entry-actions button {
            width: 2rem; height: 2rem;
            display: flex; align-items: center; justify-content: center;
            border: none; border-radius: 6px;
            background: rgba(99, 102, 241, 0.1);
            color: var(--primary-color);
            cursor: pointer;
            transition: all 0.2s ease;
        }
        .secret-entry-actions button:hover { background: var(--primary-color); color: #fff; }
        .secret-type-badge {
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 600;
            color: #fff;
            background: linear-gradient(135deg, #8b5cf6, #6366f1);
        }

        .password-card:hover {
            transform: translateY(-8px);
            box-shadow: var(--shadow-xl);
        }

        .password-header {
            display: flex;
            align-items: center;
            gap: 1rem;
            margin-bottom: 1.5rem;
        }

        .site-icon {
            width: 3.5rem;
            height: 3.5rem;
            border-radius: var(--border-radius-lg);
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-size: 1.5rem;
            box-shadow: var(--shadow-md);
        }

        .password-meta h3 {
            color: var(--text-primary);
            margin-bottom: 0.5rem;
            font-size: 1.25rem;
            font-weight: 700;
        }

        .category-badge {
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            color: white;
            padding: 0.25rem 0.75rem;
            border-radius: var(--border-radius-xl);
            font-size: 0.75rem;
            font-weight: 600;
            display: inline-block;
        }

        .password-field {
            margin: 1rem 0;
        }

        .password-field label {
            display: block;
            color: var(--text-secondary);
            font-size: 0.875rem;
            font-weight: 600;
            margin-bottom: 0.375rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .password-field .value {
            color: var(--text-primary);
            font-size: 1rem;
            word-break: break-all;
            font-family: 'SF Mono', 'Monaco', 'Cascadia Code', monospace;
        }

        .password-field .value a {
            color: var(--primary-color);
            text-decoration: none;
        }

        .password-field .value a:hover {
            text-decoration: underline;
        }

        .password-actions {
            display: flex;
            gap: 0.5rem;
            margin-top: 1.5rem;
            flex-wrap: wrap;
        }

        .password-actions .btn {
            flex: 1;
            min-width: 3rem;
            justify-content: center;
        }

        /* 密码历史记录模态框 */
        .modal {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0, 0, 0, 0.5);
            backdrop-filter: blur(5px);
            z-index: 1000;
            display: none;
            justify-content: center;
            align-items: center;
            padding: 1rem;
        }

        .modal.show {
            display: flex;
        }

        .modal-content {
            background: var(--card-background);
            border-radius: var(--border-radius-xl);
            padding: 2rem;
            max-width: 50rem;
            width: 100%;
            max-height: 80vh;
            overflow-y: auto;
            box-shadow: var(--shadow-xl);
        }

        .modal-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1.5rem;
            padding-bottom: 1rem;
            border-bottom: 2px solid var(--border-color);
        }

        .modal-header h3 {
            color: var(--text-primary);
            font-size: 1.5rem;
            font-weight: 700;
        }

        .modal-header-actions {
            display: flex;
            gap: 0.5rem;
            align-items: center;
        }

        .close-btn {
            background: none;
            border: none;
            font-size: 1.5rem;
            cursor: pointer;
            color: var(--text-secondary);
            padding: 0.5rem;
            border-radius: var(--border-radius-sm);
            transition: all var(--transition-normal);
        }

        .close-btn:hover {
            background: var(--border-color);
            color: var(--text-primary);
        }

        .history-item {
            background: #f8fafc;
            border: 1px solid var(--border-color);
            border-radius: var(--border-radius-lg);
            padding: 1.5rem;
            margin-bottom: 1rem;
            transition: all var(--transition-normal);
        }

        .history-item:hover {
            box-shadow: var(--shadow-md);
        }

        .history-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
            flex-wrap: wrap;
            gap: 0.5rem;
        }

        .history-date {
            color: var(--text-secondary);
            font-size: 0.875rem;
            font-weight: 600;
        }

        .history-actions {
            display: flex;
            gap: 0.5rem;
            flex-wrap: wrap;
        }

        .history-password {
            font-family: 'SF Mono', 'Monaco', 'Cascadia Code', monospace;
            background: white;
            border: 1px solid var(--border-color);
            border-radius: var(--border-radius-sm);
            padding: 0.75rem;
            margin: 0.5rem 0;
            word-break: break-all;
        }

        .empty-history {
            text-align: center;
            padding: 3rem;
            color: var(--text-secondary);
        }

        .empty-history .icon {
            font-size: 3rem;
            margin-bottom: 1rem;
            opacity: 0.5;
        }

        /* 分页组件 */
        .pagination-container {
            margin-top: 2rem;
            padding: 1.5rem;
            background: var(--card-background);
            border-radius: var(--border-radius-xl);
            box-shadow: var(--shadow-lg);
            border: 1px solid rgba(255, 255, 255, 0.2);
        }
        
        .pagination {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 1rem;
        }
        
        .pagination-info {
            color: var(--text-secondary);
            font-size: 0.875rem;
            font-weight: 500;
        }
        
        .pagination-controls {
            display: flex;
            align-items: center;
            gap: 0.5rem;
            flex-wrap: wrap;
        }
        
        .pagination-ellipsis {
            color: var(--text-secondary);
            padding: 0 0.5rem;
            font-weight: 600;
        }

        /* 表单组件 */
        .form-section {
            background: var(--card-background);
            backdrop-filter: blur(20px);
            border-radius: var(--border-radius-xl);
            padding: 2rem;
            box-shadow: var(--shadow-lg);
            border: 1px solid rgba(255, 255, 255, 0.2);
        }

        .form-group {
            margin-bottom: 1.5rem;
        }

        .form-group label {
            display: block;
            color: var(--text-primary);
            margin-bottom: 0.5rem;
            font-weight: 600;
            font-size: 0.875rem;
        }

        .form-control {
            width: 100%;
            padding: 0.875rem 1rem;
            border: 2px solid var(--border-color);
            border-radius: var(--border-radius-md);
            font-size: 1rem;
            transition: all var(--transition-normal);
            background: rgba(255, 255, 255, 0.8);
        }

        .form-control:focus {
            outline: none;
            border-color: var(--primary-color);
            box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.1);
        }

        .input-group {
            position: relative;
        }

        .input-group-append {
            position: absolute;
            right: 1rem;
            top: 50%;
            transform: translateY(-50%);
        }

        .toggle-btn {
            background: none;
            border: none;
            cursor: pointer;
            color: var(--text-secondary);
            padding: 0.5rem;
            border-radius: var(--border-radius-sm);
            transition: all var(--transition-normal);
        }

        .toggle-btn:hover {
            background: var(--border-color);
            color: var(--text-primary);
        }

        /* 分类管理 */
        .category-management {
            background: linear-gradient(135deg, #f0f9ff, #e0f2fe);
            padding: 1.5rem;
            border-radius: var(--border-radius-lg);
            margin-bottom: 1.5rem;
            border: 2px solid #bae6fd;
        }

        .category-management h4 {
            color: var(--text-primary);
            margin-bottom: 1rem;
            font-size: 1rem;
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }

        .category-input-group {
            display: flex;
            gap: 0.5rem;
            margin-bottom: 1rem;
        }

        .category-input {
            flex: 1;
            padding: 0.5rem 0.75rem;
            border: 2px solid var(--border-color);
            border-radius: var(--border-radius-sm);
            font-size: 0.875rem;
        }

        .category-tags {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            margin-top: 1rem;
        }

        .category-tag {
            background: var(--primary-color);
            color: white;
            padding: 0.25rem 0.75rem;
            border-radius: var(--border-radius-xl);
            font-size: 0.75rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }

        .category-tag .remove-btn {
            background: none;
            border: none;
            color: white;
            cursor: pointer;
            padding: 0;
            font-size: 0.875rem;
            opacity: 0.8;
        }

        .category-tag .remove-btn:hover {
            opacity: 1;
        }

        /* 密码生成器 */
        .password-generator {
            background: linear-gradient(135deg, #f8fafc, #f1f5f9);
            padding: 1.5rem;
            border-radius: var(--border-radius-lg);
            margin-bottom: 1.5rem;
            border: 2px solid var(--border-color);
        }

        .password-generator h4 {
            color: var(--text-primary);
            margin-bottom: 1rem;
            font-size: 1rem;
            font-weight: 700;
        }

        .generator-options {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(12.5rem, 1fr));
            gap: 1rem;
            margin-bottom: 1rem;
        }

        .checkbox-group {
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }

        .checkbox-group input[type="checkbox"] {
            width: auto;
            accent-color: var(--primary-color);
        }

        .range-group {
            display: flex;
            flex-direction: column;
            gap: 0.5rem;
        }

        .range-input {
            width: 100%;
            accent-color: var(--primary-color);
        }

        .range-value {
            font-weight: 600;
            color: var(--primary-color);
        }

        /* WebDAV配置 */
        .webdav-section {
            background: linear-gradient(135deg, #f0f9ff, #e0f2fe);
            padding: 1.5rem;
            border-radius: var(--border-radius-lg);
            margin-bottom: 1.5rem;
            border: 2px solid #bae6fd;
        }

        .webdav-section h4 {
            color: var(--text-primary);
            margin-bottom: 1rem;
            font-size: 1.125rem;
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }

        .backup-files {
            max-height: 12.5rem;
            overflow-y: auto;
            border: 1px solid var(--border-color);
            border-radius: var(--border-radius-sm);
            padding: 0.75rem;
            background: white;
        }

        .backup-file {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 0.5rem 0;
            border-bottom: 1px solid var(--border-color);
        }

        .backup-file:last-child {
            border-bottom: none;
        }

        .backup-file-actions {
            display: flex;
            gap: 0.5rem;
        }

        /* 重复提示 */
        .duplicate-warning {
            background: linear-gradient(135deg, #fef3c7, #fde68a);
            border: 2px solid #f59e0b;
            border-radius: var(--border-radius-lg);
            padding: 1rem;
            margin-bottom: 1.5rem;
            color: #92400e;
        }

        .duplicate-warning h4 {
            margin: 0 0 0.5rem 0;
            color: #92400e;
            font-size: 1rem;
            font-weight: 700;
        }

        .duplicate-warning p {
            margin: 0;
            font-size: 0.875rem;
        }

        /* 空状态 */
        .empty-state {
            grid-column: 1 / -1;
            text-align: center;
            padding: 5rem 1.25rem;
            color: var(--text-secondary);
        }

        .empty-state .icon {
            font-size: 4rem;
            margin-bottom: 1.5rem;
            opacity: 0.5;
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        .empty-state h3 {
            font-size: 1.5rem;
            margin-bottom: 0.75rem;
            color: var(--text-primary);
        }

        .empty-state p {
            font-size: 1rem;
        }

        /* 通知组件 */
        .notification {
            position: fixed;
            top: 1.5rem;
            right: 1.5rem;
            background: var(--success-color);
            color: white;
            padding: 1rem 1.5rem;
            border-radius: var(--border-radius-md);
            box-shadow: var(--shadow-lg);
            z-index: 1001;
            transform: translateX(25rem);
            transition: transform var(--transition-normal);
            display: flex;
            align-items: center;
            gap: 0.75rem;
            font-weight: 600;
            max-width: 20rem;
        }

        .notification.show {
            transform: translateX(0);
        }

        .notification.error {
            background: var(--danger-color);
        }

        .notification.warning {
            background: var(--warning-color);
        }

        .notification.info {
            background: var(--info-color);
        }

        /* 加载动画 */
        .loading {
            display: inline-block;
            width: 1.25rem;
            height: 1.25rem;
            border: 3px solid rgba(255, 255, 255, 0.3);
            border-top: 3px solid white;
            border-radius: 50%;
            animation: spin 1s linear infinite;
        }

        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }

        /* 响应式设计 */
        @media (max-width: 768px) {
            .app-container { 
                padding: 0.75rem; 
            }
            
            .app-header {
                flex-direction: column;
                gap: 1rem;
                text-align: center;
            }
            
            .header-actions {
                justify-content: center;
            }
            
            .toolbar {
                flex-direction: column;
                align-items: stretch;
            }
            
            .search-container {
                min-width: auto;
            }
            
            .passwords-grid {
                grid-template-columns: 1fr;
            }
            
            .password-actions {
                flex-direction: column;
            }

            .generator-options {
                grid-template-columns: 1fr;
            }

            .notification {
                right: 0.75rem;
                left: 0.75rem;
                max-width: none;
                transform: translateY(-5rem);
            }

            .notification.show {
                transform: translateY(0);
            }

            .pagination {
                flex-direction: column;
                text-align: center;
            }
            
            .pagination-controls {
                justify-content: center;
            }

            .modal-content {
                margin: 1rem;
                max-height: 90vh;
            }

            .history-header {
                flex-direction: column;
                align-items: stretch;
                gap: 1rem;
            }

            .history-actions {
                justify-content: center;
            }

            .modal-header-actions {
                flex-direction: column;
                gap: 0.5rem;
            }

            .category-input-group {
                flex-direction: column;
            }
        }

        /* 工具类 */
        .hidden { 
            display: none !important; 
        }

        .text-center { 
            text-align: center; 
        }

        .flex { display: flex; }
        .flex-col { flex-direction: column; }
        .items-center { align-items: center; }
        .justify-center { justify-content: center; }
        .justify-between { justify-content: space-between; }
        .gap-1 { gap: 0.25rem; }
        .gap-2 { gap: 0.5rem; }
        .gap-3 { gap: 0.75rem; }
        .gap-4 { gap: 1rem; }

        .w-full { width: 100%; }
        .h-full { height: 100%; }

        .mb-0 { margin-bottom: 0; }
        .mb-1 { margin-bottom: 0.25rem; }
        .mb-2 { margin-bottom: 0.5rem; }
        .mb-3 { margin-bottom: 0.75rem; }
        .mb-4 { margin-bottom: 1rem; }

        .mt-0 { margin-top: 0; }
        .mt-1 { margin-top: 0.25rem; }
        .mt-2 { margin-top: 0.5rem; }
        .mt-3 { margin-top: 0.75rem; }
        .mt-4 { margin-top: 1rem; }
    </style>
</head>
<body>
    <div class="particles" id="particles"></div>

    <!-- 登录界面 -->
    <section id="authSection" class="auth-section">
        <article class="auth-card">
            <div class="logo"><div class="avatar">
    <img src="https://yanxuan.nosdn.127.net/233a2a8170847d3287ec058c51cf60a9.jpg" alt="spassword-deno" style="width:20%;height:20%;border-radius:50%;object-fit:cover;"/>
            </div>
</div>
            <header>
                <h1>密码管理器 Pro</h1>
                <p>安全、便捷、智能的密码管理解决方案</p>
            </header>
            <button id="oauthLoginBtn" class="btn btn-primary btn-lg" type="button">
                <i class="fas fa-sign-in-alt"></i>
                开始使用 OAuth 登录
            </button>

            <div style="margin: 1.25rem 0 0.75rem; color: var(--text-secondary); font-size: 0.9rem;">— 或使用秘钥密码登录 —</div>
            <div style="display: flex; flex-direction: column; gap: 0.75rem;">
                <input type="password" id="masterPasswordInput" class="form-control" placeholder="输入秘钥密码" autocomplete="current-password">
                <button id="masterLoginBtn" class="btn btn-secondary btn-lg" type="button">
                    <i class="fas fa-key"></i>
                    使用秘钥密码登录
                </button>
                <small style="color: var(--text-secondary);">秘钥密码需先用 OAuth 登录后在「云备份」页设置；OAuth 账号无法登录时可用它进入同一账号。</small>
            </div>
            
            <!-- 二开仓库链接 -->
            <div class="github-link">
                <a href="https://github.com/zhoudedi/xiaozhou-cloudflare-spassword" target="_blank" rel="noopener noreferrer">
                    <i class="fab fa-github"></i>
                    xiaozhou-cloudflare-spassword - 你的私人密码管家
                </a>
            </div>
        </article>
    </section>


    <!-- 主应用界面 -->
    <div id="mainApp" class="app-container hidden">
        <!-- 应用头部 -->
        <header class="app-header">
            <div class="user-profile">
                <div class="user-avatar" id="userAvatar">
                    <i class="fas fa-user"></i>
                </div>
                <div class="user-info">
                    <h2 id="userName">用户名</h2>
                    <p id="userEmail">user@example.com</p>
                </div>
            </div>
            <nav class="header-actions">
                <button class="btn btn-danger" onclick="logout()" type="button">
                    <i class="fas fa-sign-out-alt"></i> 
                    <span>登出</span>
                </button>
            </nav>
        </header>

        <!-- 导航标签 -->
        <nav class="nav-tabs">
            <div class="nav-tab active" onclick="switchTab('passwords')">
                <i class="fas fa-key"></i> 密码管理
            </div>
            <div class="nav-tab" onclick="switchTab('add-password')">
                <i class="fas fa-plus"></i> 添加密码
            </div>
            <div class="nav-tab" onclick="switchTab('backup')">
                <i class="fas fa-cloud"></i> 云备份
            </div>
            <div class="nav-tab" onclick="switchTab('import-export')">
                <i class="fas fa-exchange-alt"></i> 导入导出
            </div>
        </nav>

        <!-- 密码管理标签页 -->
        <div id="passwords-tab" class="tab-content active">
            <!-- 工具栏 -->
            <section class="toolbar">
                <div class="search-container">
                    <i class="fas fa-search search-icon"></i>
                    <input 
                        type="search" 
                        id="searchInput" 
                        class="search-input"
                        placeholder="搜索网站、用户名或备注..."
                        autocomplete="off"
                    >
                </div>
                <div style="display: flex; gap: 0.5rem; align-items: center;">
                    <select id="categoryFilter" class="filter-select">
                        <option value="">🏷️ 所有分类</option>
                    </select>
                    <button type="button" class="btn btn-secondary btn-sm" onclick="dedupePasswords()" title="同域名+同用户名的重复账号只保留最新一条，秘钥集合不自动删除">
                        <i class="fas fa-broom"></i> 清理重复
                    </button>
                </div>
            </section>

            <!-- 密码列表 -->
            <main>
                <section class="passwords-grid" id="passwordsGrid">
                    <!-- 密码卡片将在这里动态生成 -->
                </section>
                <!-- 分页容器将在这里动态生成 -->
            </main>
        </div>

        <!-- 添加密码标签页 -->
        <div id="add-password-tab" class="tab-content">
            <div class="form-section">
                <h2 style="margin-bottom: 1.5rem; color: var(--text-primary);">✨ 添加新密码</h2>
                
                <!-- 分类管理 -->
                <fieldset class="category-management">
                    <legend><i class="fas fa-tags"></i> 分类管理</legend>
                    <div class="category-input-group">
                        <input type="text" id="newCategoryInput" class="category-input" placeholder="输入新分类名称..." maxlength="20">
                        <button type="button" class="btn btn-primary btn-sm" onclick="addCategory()">
                            <i class="fas fa-plus"></i> 添加分类
                        </button>
                    </div>
                    <div class="category-tags" id="categoryTags">
                        <!-- 分类标签将在这里动态生成 -->
                    </div>
                </fieldset>
                
                <!-- 重复检查提示 -->
                <div id="duplicateWarning" class="duplicate-warning hidden">
                    <h4>⚠️ 检测到重复账户</h4>
                    <p id="duplicateMessage"></p>
                </div>
                
                <form id="passwordForm">
                    <!-- 二开：记录类型切换 -->
                    <div class="entry-type-switch">
                        <button type="button" class="entry-type-btn active" id="typeBtnPassword" onclick="setEntryType('password')">
                            <i class="fas fa-user-lock"></i> 账号密码
                        </button>
                        <button type="button" class="entry-type-btn" id="typeBtnSecret" onclick="setEntryType('secret')">
                            <i class="fas fa-key"></i> 秘钥集合
                        </button>
                    </div>
                    <div class="form-group">
                        <label for="siteName">🌐 网站/服务名称 *</label>
                        <input type="text" id="siteName" class="form-control" required placeholder="例如：GitHub、OpenAI、我的服务器" autocomplete="off">
                    </div>

                    <!-- 登录账号字段：账号密码类型必填；秘钥集合类型可选，用于保存该平台的登录账号密码 -->
                    <div id="loginFields">
                    <div class="form-group">
                        <label for="username" id="usernameLabel">👤 用户名/邮箱 *</label>
                        <input type="text" id="username" class="form-control" required placeholder="your@email.com" autocomplete="username">
                    </div>
                    <div class="form-group">
                        <label for="password" id="passwordLabel">🔑 密码 <span id="passwordRequiredLabel">*</span></label>
                        <div class="input-group">
                            <input type="password" id="password" class="form-control" placeholder="输入密码或留空保持不变" autocomplete="new-password">
                            <div class="input-group-append">
                                <button type="button" class="toggle-btn" onclick="togglePasswordVisibility('password')">
                                    <i class="fas fa-eye"></i>
                                </button>
                            </div>
                        </div>
                        <small id="passwordHint" class="hidden" style="color: var(--text-secondary); margin-top: 0.5rem; display: block;">
                            编辑模式：留空表示不修改密码
                        </small>
                        <label id="clearPasswordWrap" class="hidden" style="color: var(--text-secondary); margin-top: 0.5rem; font-size: 0.875rem;">
                            <input type="checkbox" id="clearLoginPassword"> 清除已保存的登录密码
                        </label>
                    </div>
                    </div><!-- /loginFields -->

                    <!-- 密码生成器（仅账号密码类型） -->
                    <fieldset class="password-generator" id="passwordGenerator">
                        <legend>🎲 智能密码生成器</legend>
                        <div class="generator-options">
                            <div class="form-group">
                                <label for="passwordLength">长度: <span id="lengthValue" class="range-value">16</span></label>
                                <input type="range" id="passwordLength" class="range-input" min="8" max="32" value="16">
                            </div>
                            <div class="checkbox-group">
                                <input type="checkbox" id="includeUppercase" checked>
                                <label for="includeUppercase">ABC 大写字母</label>
                            </div>
                            <div class="checkbox-group">
                                <input type="checkbox" id="includeLowercase" checked>
                                <label for="includeLowercase">abc 小写字母</label>
                            </div>
                            <div class="checkbox-group">
                                <input type="checkbox" id="includeNumbers" checked>
                                <label for="includeNumbers">123 数字</label>
                            </div>
                            <div class="checkbox-group">
                                <input type="checkbox" id="includeSymbols">
                                <label for="includeSymbols">!@# 特殊符号</label>
                            </div>
                        </div>
                        <button type="button" class="btn btn-secondary" onclick="generatePassword()">
                            <i class="fas fa-magic"></i> 生成强密码
                        </button>
                    </fieldset>

                    <!-- 二开：秘钥集合类型专属字段 -->
                    <div id="secretFields" style="display: none;">
                        <div class="secrets-editor">
                            <div class="secrets-editor-header">
                                <label><i class="fas fa-key"></i> 秘钥条目（可添加多个）</label>
                                <button type="button" class="btn btn-secondary btn-sm" onclick="addSecretRow()">
                                    <i class="fas fa-plus"></i> 添加秘钥
                                </button>
                            </div>
                            <div id="secretsRows"></div>
                            <p class="secrets-empty-tip" id="secretsEmptyTip">还没有秘钥条目，点右上角「添加秘钥」新增一行（如 UUID、API Key、Token 等）。</p>
                        </div>
                    </div>

                    <div class="form-group">
                        <label for="category">📁 选择分类</label>
                        <select id="category" class="form-control">
                            <option value="">选择分类</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label for="url">🔗 网站链接</label>
                        <input type="url" id="url" class="form-control" placeholder="https://example.com" autocomplete="url">
                    </div>
                    <div class="form-group">
                        <label for="notes">📝 备注信息</label>
                        <textarea id="notes" class="form-control" rows="3" placeholder="添加备注信息..."></textarea>
                    </div>
                    <div class="flex gap-4 mt-4">
                        <button type="submit" class="btn btn-primary w-full" id="submitBtn">
                            <i class="fas fa-save"></i> 保存
                        </button>
                        <button type="button" class="btn btn-secondary" onclick="clearForm()">
                            <i class="fas fa-eraser"></i> 清空表单
                        </button>
                    </div>
                </form>
            </div>
        </div>

        <!-- 云备份标签页 -->
        <div id="backup-tab" class="tab-content">
            <!-- 秘钥密码 -->
            <div class="form-section" style="margin-bottom: 1.5rem;">
                <h2 style="margin-bottom: 1rem; color: var(--text-primary);">🔐 秘钥密码</h2>
                <p id="masterPasswordStatus" style="color: var(--text-secondary); margin-bottom: 1rem;">正在查询设置状态…</p>
                <div class="form-group">
                    <label for="masterCurrentPassword">当前秘钥密码（修改/吊销时填写，OAuth 登录可不填）</label>
                    <input type="password" id="masterCurrentPassword" class="form-control" placeholder="当前秘钥密码" autocomplete="current-password">
                </div>
                <div class="form-group">
                    <label for="masterNewPassword">新秘钥密码（至少 10 位，建议 12 位以上）</label>
                    <input type="password" id="masterNewPassword" class="form-control" placeholder="设置秘钥密码" autocomplete="new-password">
                </div>
                <div class="form-group">
                    <label for="masterConfirmPassword">再次输入新秘钥密码</label>
                    <input type="password" id="masterConfirmPassword" class="form-control" placeholder="再次输入" autocomplete="new-password">
                </div>
                <div class="flex gap-3 mt-4">
                    <button class="btn btn-primary" onclick="setMasterPassword()" type="button">
                        <i class="fas fa-save"></i> 设置/修改秘钥密码
                    </button>
                    <button class="btn btn-danger" onclick="deleteMasterPassword()" type="button">
                        <i class="fas fa-trash"></i> 吊销秘钥密码
                    </button>
                </div>
                <small style="color: var(--text-secondary); margin-top: 0.75rem; display: block;">设置后：登录页可用秘钥密码登录同一账号；AI、浏览器扩展、油猴脚本可凭它调用 API 读写。服务端只存哈希不存明文，忘记只能用 OAuth 登录后重设，请妥善保管。</small>
            </div>
            <!-- WebDAV配置 -->
            <div class="form-section">
                <h2 style="margin-bottom: 1.5rem; color: var(--text-primary);">☁️ WebDAV 云备份配置</h2>
                <div class="webdav-section">
                    <h4><i class="fas fa-cog"></i> 连接配置</h4>
                    <div class="form-group">
                        <label for="webdavUrl">🌐 WebDAV 地址</label>
                        <input type="url" id="webdavUrl" class="form-control" placeholder="https://" autocomplete="url">
                        <small style="color: var(--text-secondary); margin-top: 0.5rem; display: block;">
                            支持 TeraCloud、坚果云、NextCloud 等 WebDAV 服务
                        </small>
                    </div>
                    <div class="form-group">
                        <label for="webdavUsername">👤 用户名</label>
                        <input type="text" id="webdavUsername" class="form-control" placeholder="WebDAV用户名" autocomplete="username">
                    </div>
                    <div class="form-group">
                        <label for="webdavPassword">🔑 密码</label>
                        <input type="password" id="webdavPassword" class="form-control" placeholder="WebDAV密码" autocomplete="current-password">
                    </div>
                    <div class="flex gap-3 mt-4">
                        <button class="btn btn-info" onclick="testWebDAVConnection()" type="button">
                            <i class="fas fa-wifi"></i> 测试连接
                        </button>
                        <button class="btn btn-primary" onclick="saveWebDAVConfig()" type="button">
                            <i class="fas fa-save"></i> 保存配置
                        </button>
                        <button class="btn btn-secondary" onclick="loadWebDAVFiles()" type="button">
                            <i class="fas fa-list"></i> 列出文件
                        </button>
                    </div>
                </div>
                
                <!-- 备份操作 -->
                <div class="webdav-section">
                    <h4><i class="fas fa-cloud-upload-alt"></i> 创建加密备份</h4>
                    <div class="form-group">
                        <label for="backupPassword">🔐 备份密码</label>
                        <input type="password" id="backupPassword" class="form-control" placeholder="设置备份密码" autocomplete="new-password">
                    </div>
                    <button class="btn btn-success w-full" onclick="createWebDAVBackup()" type="button">
                        <i class="fas fa-cloud-upload-alt"></i> 创建加密备份
                    </button>
                </div>

                <!-- 备份文件列表 -->
                <div class="webdav-section">
                    <h4><i class="fas fa-history"></i> 备份文件</h4>
                    <div class="backup-files" id="backupFilesList">
                        <p class="text-center" style="color: #6b7280;">点击"列出文件"查看备份</p>
                    </div>
                </div>
            </div>
        </div>

        <!-- 导入导出标签页 -->
        <div id="import-export-tab" class="tab-content">
            <div class="form-section">
                <h2 style="margin-bottom: 1.5rem; color: var(--text-primary);">📤 加密导出</h2>
                <div class="form-group">
                    <label for="exportPassword">🔐 导出密码</label>
                    <input type="password" id="exportPassword" class="form-control" placeholder="设置导出密码" autocomplete="new-password">
                </div>
                <button class="btn btn-primary w-full" onclick="exportData()" type="button">
                    <i class="fas fa-download"></i> 加密导出数据
                </button>
            </div>

            <div class="form-section" style="margin-top: 1.5rem;">
                <h2 style="margin-bottom: 1.5rem; color: var(--text-primary);">📥 加密导入</h2>
                <div class="form-group">
                    <label for="importFile">📁 选择加密文件</label>
                    <input type="file" id="importFile" class="form-control" accept=".json" onchange="handleFileSelect()">
                </div>
                <div id="encryptedImportForm" class="hidden">
                    <div class="form-group">
                        <label for="importPassword">🔐 导入密码</label>
                        <input type="password" id="importPassword" class="form-control" placeholder="输入导入密码" autocomplete="off">
                    </div>
                </div>
                <div class="flex gap-4 mt-4">
                    <button class="btn btn-primary w-full" onclick="importData()" type="button">
                        <i class="fas fa-upload"></i> 开始导入
                    </button>
                </div>
            </div>
        </div>
    </div>

    <!-- 通用确认模态框（替代原生 confirm，自动化浏览器会直接取消原生弹窗） -->
    <div id="confirmModal" class="modal">
        <div class="modal-content" style="max-width: 26rem;">
            <div class="modal-header">
                <h3>请确认</h3>
            </div>
            <p id="confirmModalText" style="margin-bottom: 1.5rem;"></p>
            <div style="display: flex; gap: 0.75rem; justify-content: flex-end;">
                <button class="btn btn-secondary" id="confirmModalCancel" type="button">取消</button>
                <button class="btn btn-danger" id="confirmModalOk" type="button">确定删除</button>
            </div>
        </div>
    </div>

    <!-- 密码历史记录模态框 -->
    <div id="historyModal" class="modal">
        <div class="modal-content">
            <div class="modal-header">
                <h3><i class="fas fa-history"></i> 密码历史记录</h3>
                <div class="modal-header-actions">
                    <button class="btn btn-danger btn-sm" onclick="deleteAllHistory()" type="button" title="删除所有历史记录">
                        <i class="fas fa-trash-alt"></i> 清空历史
                    </button>
                    <button class="close-btn" onclick="closeHistoryModal()" type="button">
                        <i class="fas fa-times"></i>
                    </button>
                </div>
            </div>
            <div id="historyContent">
                <!-- 历史记录内容将在这里动态生成 -->
            </div>
        </div>
    </div>

    <script>
        // 全局变量
        let authToken = localStorage.getItem('authToken');
        let currentUser = null;
        let passwords = [];
        let categories = [];
        let editingPasswordId = null;
        let selectedFile = null;
        let currentTab = 'passwords';
        let currentPasswordId = null; // 当前查看历史记录的密码ID
        let currentEntryType = 'password'; // 二开：当前表单记录类型 password | secret
        
        // 分页相关变量
        let currentPage = 1;
        let totalPages = 1;
        let pageLimit = 50;
        let searchQuery = '';
        let categoryFilter = '';

        // ===== 二开：记录类型与秘钥条目管理 =====
        function setEntryType(type) {
            currentEntryType = type;
            const isSecret = type === 'secret';
            document.getElementById('typeBtnPassword').classList.toggle('active', !isSecret);
            document.getElementById('typeBtnSecret').classList.toggle('active', isSecret);
            // 用户名/密码两种类型都保留：秘钥集合时是该平台的登录账号，可选填。
            document.getElementById('secretFields').style.display = isSecret ? '' : 'none';
            document.getElementById('passwordGenerator').style.display = isSecret ? 'none' : '';
            document.getElementById('usernameLabel').textContent =
                isSecret ? '👤 用户名/邮箱（可选，平台登录账号）' : '👤 用户名/邮箱 *';
            document.getElementById('passwordRequiredLabel').textContent =
                isSecret ? '（可选，平台登录密码）' : (editingPasswordId ? '' : '*');
            document.getElementById('username').required = !isSecret;
            document.getElementById('password').required = !isSecret && !editingPasswordId;
            document.getElementById('username').placeholder =
                isSecret ? '该平台登录邮箱/账号，可留空' : 'your@email.com';
            document.getElementById('password').placeholder =
                editingPasswordId ? '留空表示不修改密码' : (isSecret ? '该平台登录密码，可留空' : '输入密码');
            const hint = document.getElementById('passwordHint');
            if (editingPasswordId) {
                hint.textContent = '编辑模式：留空表示不修改密码';
                hint.classList.remove('hidden');
            } else if (isSecret) {
                hint.textContent = '秘钥集合可同时保存该平台的登录账号密码，之后扩展填充时也能用；不填也可以。';
                hint.classList.remove('hidden');
            } else {
                hint.classList.add('hidden');
            }
            if (!isSecret) {
                document.getElementById('clearPasswordWrap').classList.add('hidden');
                document.getElementById('clearLoginPassword').checked = false;
            }
        }

        function addSecretRow(label = '', value = '', id = '') {
            const container = document.getElementById('secretsRows');
            const row = document.createElement('div');
            row.className = 'secret-row';
            row.dataset.secretId = id || '';
            row.innerHTML = \`
                <input type="text" class="form-control secret-label" placeholder="名称，如 UUID / API Key" value="\${label.replace(/"/g, '&quot;')}">
                <input type="text" class="form-control secret-value" placeholder="对应的值" value="\${value.replace(/"/g, '&quot;')}">
                <button type="button" class="remove-secret" onclick="removeSecretRow(this)" title="删除此条目">
                    <i class="fas fa-trash"></i>
                </button>
            \`;
            container.appendChild(row);
            updateSecretsEmptyTip();
        }

        function removeSecretRow(btn) {
            btn.closest('.secret-row').remove();
            updateSecretsEmptyTip();
        }

        function updateSecretsEmptyTip() {
            const tip = document.getElementById('secretsEmptyTip');
            const count = document.querySelectorAll('#secretsRows .secret-row').length;
            if (tip) tip.style.display = count > 0 ? 'none' : 'block';
        }

        function clearSecretRows() {
            document.getElementById('secretsRows').innerHTML = '';
            updateSecretsEmptyTip();
        }

        function collectSecrets() {
            const rows = document.querySelectorAll('#secretsRows .secret-row');
            const result = [];
            rows.forEach(row => {
                const label = row.querySelector('.secret-label').value.trim();
                const value = row.querySelector('.secret-value').value;
                if (label || value) {
                    result.push({
                        id: row.dataset.secretId || '',
                        label: label || '秘钥',
                        value: value
                    });
                }
            });
            return result;
        }

        // 显示/隐藏秘钥值（按需从服务端 reveal）
        async function toggleSecretDisplay(passwordId, secretId) {
            const el = document.getElementById(\`secret-val-\${secretId}\`);
            if (!el) return;
            if (el.dataset.revealed === 'true') {
                el.textContent = '••••••••';
                el.dataset.revealed = 'false';
                return;
            }
            try {
                const res = await fetch(\`/api/passwords/\${passwordId}/reveal\`, {
                    headers: { 'Authorization': 'Bearer ' + authToken }
                });
                if (!res.ok) throw new Error('reveal failed');
                const data = await res.json();
                const found = (data.secrets || []).find(s => s.id === secretId);
                if (found) {
                    el.textContent = found.value;
                    el.dataset.revealed = 'true';
                } else {
                    showNotification('未找到该秘钥', 'error');
                }
            } catch (error) {
                showNotification('显示失败', 'error');
            }
        }

        async function copySecret(passwordId, secretId) {
            try {
                const res = await fetch(\`/api/passwords/\${passwordId}/reveal\`, {
                    headers: { 'Authorization': 'Bearer ' + authToken }
                });
                if (!res.ok) throw new Error('reveal failed');
                const data = await res.json();
                const found = (data.secrets || []).find(s => s.id === secretId);
                if (found) {
                    await navigator.clipboard.writeText(found.value);
                    showNotification('秘钥已复制 ✅');
                } else {
                    showNotification('未找到该秘钥', 'error');
                }
            } catch (error) {
                showNotification('复制失败', 'error');
            }
        }

        // 创建粒子背景
        function createParticles() {
            const particles = document.getElementById('particles');
            for (let i = 0; i < 50; i++) {
                const particle = document.createElement('div');
                particle.className = 'particle';
                particle.style.left = Math.random() * 100 + '%';
                particle.style.width = particle.style.height = Math.random() * 10 + 5 + 'px';
                particle.style.animationDelay = Math.random() * 20 + 's';
                particle.style.animationDuration = (Math.random() * 10 + 10) + 's';
                particles.appendChild(particle);
            }
        }

        // 初始化应用
        document.addEventListener('DOMContentLoaded', function() {
            createParticles();
            
            if (authToken) {
                verifyAuth();
            } else {
                showAuthSection();
            }
            
            setupEventListeners();
        });

        // 设置事件监听器 - 支持分页
        function setupEventListeners() {
            const searchInput = document.getElementById('searchInput');
            const categoryFilter = document.getElementById('categoryFilter');
            
            // 防抖搜索
            let searchTimeout;
            searchInput.addEventListener('input', function() {
                clearTimeout(searchTimeout);
                searchTimeout = setTimeout(() => {
                    filterPasswords();
                }, 500);
            });
            
            categoryFilter.addEventListener('change', filterPasswords);
            
            document.getElementById('passwordLength').addEventListener('input', function() {
                document.getElementById('lengthValue').textContent = this.value;
            });
            document.getElementById('passwordForm').addEventListener('submit', handlePasswordSubmit);
            document.getElementById('oauthLoginBtn').addEventListener('click', handleOAuthLogin);
            document.getElementById('masterLoginBtn').addEventListener('click', handleMasterLogin);
            document.getElementById('masterPasswordInput').addEventListener('keypress', function(e) {
                if (e.key === 'Enter') handleMasterLogin();
            });
            
            // 添加重复检查监听器
            document.getElementById('url').addEventListener('blur', checkForDuplicates);
            document.getElementById('username').addEventListener('blur', checkForDuplicates);
            
            // 新分类输入框回车事件
            document.getElementById('newCategoryInput').addEventListener('keypress', function(e) {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    addCategory();
                }
            });
            
            document.addEventListener('keydown', function(e) {
                if (e.key === 'Escape') {
                    hideDuplicateWarning();
                    closeHistoryModal();
                }
                if (e.ctrlKey && e.key === 'k') {
                    e.preventDefault();
                    document.getElementById('searchInput').focus();
                }
            });
        }

        // 添加分类
        async function addCategory() {
            const input = document.getElementById('newCategoryInput');
            const categoryName = input.value.trim();
            
            if (!categoryName) {
                showNotification('请输入分类名称', 'warning');
                return;
            }
            
            if (categoryName.length > 20) {
                showNotification('分类名称不能超过20个字符', 'warning');
                return;
            }
            
            if (categories.includes(categoryName)) {
                showNotification('该分类已存在', 'warning');
                return;
            }
            
            try {
                const response = await fetch('/api/categories', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({
                        action: 'add',
                        category: categoryName
                    })
                });
                
                const result = await response.json();
                if (result.success) {
                    input.value = '';
                    showNotification('分类已添加 🏷️');
                    await loadCategories();
                } else {
                    showNotification('添加分类失败', 'error');
                }
            } catch (error) {
                console.error('添加分类失败:', error);
                showNotification('添加分类失败', 'error');
            }
        }

        // 删除分类
        async function removeCategory(categoryName) {
            if (!confirm(\`确定要删除分类"\${categoryName}"吗？\`)) {
                return;
            }
            
            try {
                const response = await fetch('/api/categories', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({
                        action: 'remove',
                        category: categoryName
                    })
                });
                
                const result = await response.json();
                if (result.success) {
                    showNotification('分类已删除 🗑️');
                    await loadCategories();
                } else {
                    showNotification('删除分类失败', 'error');
                }
            } catch (error) {
                console.error('删除分类失败:', error);
                showNotification('删除分类失败', 'error');
            }
        }

        // 渲染分类标签
        function renderCategoryTags() {
            const container = document.getElementById('categoryTags');
            
            if (categories.length === 0) {
                container.innerHTML = '<p style="color: var(--text-secondary); font-size: 0.875rem;">暂无自定义分类</p>';
                return;
            }
            
            container.innerHTML = categories.map(category => \`
                <div class="category-tag">
                    <span>\${category}</span>
                    <button type="button" class="remove-btn" onclick="removeCategory('\${category}')" title="删除分类">
                        <i class="fas fa-times"></i>
                    </button>
                </div>
            \`).join('');
        }

        // 检查重复账户
        async function checkForDuplicates() {
            const url = document.getElementById('url').value;
            const username = document.getElementById('username').value;
            
            if (!url || !username || editingPasswordId) {
                hideDuplicateWarning();
                return;
            }
            
            try {
                const response = await fetch('/api/check-duplicate', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({ url, username, entryType: currentEntryType })
                });
                
                const result = await response.json();
                
                if (result.isDuplicate) {
                    showDuplicateWarning(result.existing);
                } else {
                    hideDuplicateWarning();
                }
            } catch (error) {
                console.error('检查重复失败:', error);
                hideDuplicateWarning();
            }
        }

        // 显示重复警告
        function showDuplicateWarning(existing) {
            const warning = document.getElementById('duplicateWarning');
            const message = document.getElementById('duplicateMessage');
            
            message.textContent = \`该网站已存在相同用户名的账户：\${existing.siteName} - \${existing.username}\`;
            warning.classList.remove('hidden');
        }

        // 隐藏重复警告
        function hideDuplicateWarning() {
            const warning = document.getElementById('duplicateWarning');
            warning.classList.add('hidden');
        }

        // 标签页切换
        function switchTab(tabName) {
            // 移除所有活动状态
            document.querySelectorAll('.nav-tab').forEach(tab => tab.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(content => content.classList.remove('active'));
            
            // 激活当前标签
            event.target.classList.add('active');
            document.getElementById(tabName + '-tab').classList.add('active');
            currentTab = tabName;
            
            // 隐藏重复警告
            hideDuplicateWarning();
            
            // 如果切换到密码管理页面，刷新数据
            if (tabName === 'passwords') {
                loadPasswords(1);
            } else if (tabName === 'backup') {
                loadMasterPasswordStatus();
                loadWebDAVConfig();
            } else if (tabName === 'add-password') {
                loadCategories();
            }
        }

        // OAuth登录处理 - 修正版本
        async function handleOAuthLogin() {
            const button = document.getElementById('oauthLoginBtn');
            const originalText = button.innerHTML;
            
            try {
                button.innerHTML = '<div class="loading"></div> 正在获取授权链接...';
                button.disabled = true;
                
                const response = await fetch('/api/oauth/login', {
                    method: 'GET'
                });
                
                if (!response.ok) {
                    const errorText = await response.text();
                    throw new Error('HTTP ' + response.status + ': ' + errorText);
                }
                
                const data = await response.json();
                
                if (data.error) {
                    throw new Error(data.error + (data.details ? ': ' + data.details : ''));
                }
                
                if (!data.authUrl) {
                    throw new Error('响应中缺少授权URL');
                }
                
                // 更新按钮状态
                button.innerHTML = '<div class="loading"></div> 正在跳转到授权页面...';
                
                // 跳转到授权页面
                window.location.href = data.authUrl;
                
            } catch (error) {
                console.error('OAuth登录失败:', error);
                showNotification('登录失败: ' + error.message, 'error');
                
                button.innerHTML = originalText;
                button.disabled = false;
            }
        }

        // 秘钥密码登录
        async function handleMasterLogin() {
            const input = document.getElementById('masterPasswordInput');
            const button = document.getElementById('masterLoginBtn');
            const password = input.value;
            if (!password) {
                showNotification('请输入秘钥密码', 'warning');
                return;
            }
            const originalText = button.innerHTML;
            try {
                button.innerHTML = '<div class="loading"></div> 正在登录...';
                button.disabled = true;
                const response = await fetch('/api/master-password/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password: password })
                });
                const data = await response.json();
                if (!response.ok || !data.token) {
                    throw new Error(data.error || '登录失败');
                }
                authToken = data.token;
                localStorage.setItem('authToken', authToken);
                currentUser = data.user;
                input.value = '';
                showNotification('秘钥密码登录成功 ✅');
                showMainApp();
                loadData();
            } catch (error) {
                showNotification('登录失败: ' + error.message, 'error');
            } finally {
                button.innerHTML = originalText;
                button.disabled = false;
            }
        }

        async function loadMasterPasswordStatus() {
            const el = document.getElementById('masterPasswordStatus');
            if (!el) return;
            try {
                const response = await fetch('/api/master-password/status', {
                    headers: { 'Authorization': 'Bearer ' + authToken }
                });
                const data = await response.json();
                if (!response.ok) throw new Error(data.error || '查询失败');
                el.textContent = data.set
                    ? '已设置秘钥密码（更新于 ' + new Date(data.updatedAt).toLocaleString() + '），可用它登录和调用 API。'
                    : '尚未设置秘钥密码。设置后，OAuth 账号无法登录时仍可进入本账号。';
            } catch (error) {
                el.textContent = '状态查询失败：' + error.message;
            }
        }

        async function setMasterPassword() {
            const current = document.getElementById('masterCurrentPassword').value;
            const password = document.getElementById('masterNewPassword').value;
            const confirmPassword = document.getElementById('masterConfirmPassword').value;
            if (password.length < 10) {
                showNotification('秘钥密码至少 10 位', 'warning');
                return;
            }
            if (password !== confirmPassword) {
                showNotification('两次输入的新秘钥密码不一致', 'warning');
                return;
            }
            try {
                const response = await fetch('/api/master-password/set', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({ password: password, currentPassword: current })
                });
                const data = await response.json();
                if (!response.ok) throw new Error(data.error || '设置失败');
                document.getElementById('masterCurrentPassword').value = '';
                document.getElementById('masterNewPassword').value = '';
                document.getElementById('masterConfirmPassword').value = '';
                showNotification('秘钥密码已设置 ✅ 请妥善保管，忘记只能用 OAuth 登录后重设');
                loadMasterPasswordStatus();
            } catch (error) {
                showNotification('设置失败: ' + error.message, 'error');
            }
        }

        async function deleteMasterPassword() {
            if (!confirm('确定吊销秘钥密码吗？吊销后将不能再用它登录和调用 API。')) return;
            try {
                const response = await fetch('/api/master-password', {
                    method: 'DELETE',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({ currentPassword: document.getElementById('masterCurrentPassword').value })
                });
                const data = await response.json();
                if (!response.ok) throw new Error(data.error || '吊销失败');
                document.getElementById('masterCurrentPassword').value = '';
                showNotification('秘钥密码已吊销');
                loadMasterPasswordStatus();
            } catch (error) {
                showNotification('吊销失败: ' + error.message, 'error');
            }
        }

        // 验证登录状态
        async function verifyAuth() {
            try {
                const response = await fetch('/api/auth/verify', {
                    headers: {
                        'Authorization': 'Bearer ' + authToken
                    }
                });
                
                const data = await response.json();
                
                if (data.authenticated) {
                    currentUser = data.user;
                    showMainApp();
                    loadData();
                } else {
                    localStorage.removeItem('authToken');
                    authToken = null;
                    showAuthSection();
                }
            } catch (error) {
                console.error('Auth verification failed:', error);
                showAuthSection();
            }
        }

        // 显示界面
        function showAuthSection() {
            document.getElementById('authSection').classList.remove('hidden');
            document.getElementById('mainApp').classList.add('hidden');
        }

        function showMainApp() {
            document.getElementById('authSection').classList.add('hidden');
            document.getElementById('mainApp').classList.remove('hidden');
            
            if (currentUser) {
                const displayName = currentUser.nickname || currentUser.username || '用户';
                document.getElementById('userName').textContent = displayName;
                document.getElementById('userEmail').textContent = currentUser.email || '';
                
                const avatar = document.getElementById('userAvatar');
                if (currentUser.avatar) {
                    avatar.innerHTML = \`<img src="\${currentUser.avatar}" alt="用户头像">\`;
                } else {
                    avatar.innerHTML = displayName.charAt(0).toUpperCase();
                }
            }
        }

        // 加载数据
        async function loadData() {
            await Promise.all([
                loadPasswords(1),
                loadCategories()
            ]);
        }

        // 加载密码列表 - 支持分页，增强错误处理
        async function loadPasswords(page = 1, search = '', category = '') {
            try {
                currentPage = page;
                searchQuery = search;
                categoryFilter = category;
                
                const params = new URLSearchParams({
                    page: page.toString(),
                    limit: pageLimit.toString()
                });
                
                if (search) params.append('search', search);
                if (category) params.append('category', category);
                
                const response = await fetch(\`/api/passwords?\${params}\`, {
                    headers: {
                        'Authorization': 'Bearer ' + authToken
                    }
                });
                
                if (!response.ok) {
                    throw new Error(\`HTTP \${response.status}: \${response.statusText}\`);
                }
                
                const contentType = response.headers.get('content-type');
                if (!contentType || !contentType.includes('application/json')) {
                    const text = await response.text();
                    throw new Error('服务器返回非JSON响应: ' + text.substring(0, 100));
                }
                
                const data = await response.json();
                
                if (data.error) {
                    throw new Error(data.error + (data.message ? ': ' + data.message : ''));
                }
                
                passwords = data.passwords || [];
                
                if (data.pagination) {
                    currentPage = data.pagination.page;
                    totalPages = data.pagination.totalPages;
                    updatePaginationInfo(data.pagination);
                }
                
                renderPasswords();
                renderPagination(data.pagination);
            } catch (error) {
                console.error('Failed to load passwords:', error);
                showNotification('加载密码失败: ' + error.message, 'error');
                
                // 在错误情况下显示空状态
                const grid = document.getElementById('passwordsGrid');
                grid.innerHTML = \`
                    <div class="empty-state">
                        <div class="icon">⚠️</div>
                        <h3>加载失败</h3>
                        <p>无法加载密码数据，请稍后重试</p>
                    </div>
                \`;
            }
        }

        // 加载分类 - 修正版本，支持自动提取分类
        async function loadCategories() {
            try {
                const response = await fetch('/api/categories', {
                    headers: {
                        'Authorization': 'Bearer ' + authToken
                    }
                });
                
                categories = await response.json();
                updateCategorySelects();
                renderCategoryTags();
            } catch (error) {
                console.error('Failed to load categories:', error);
            }
        }

        // 更新分类选择器
        function updateCategorySelects() {
            const categoryFilterSelect = document.getElementById('categoryFilter');
            const categorySelect = document.getElementById('category');
            
            categoryFilterSelect.innerHTML = '<option value="">🏷️ 所有分类</option>';
            categorySelect.innerHTML = '<option value="">选择分类</option>';
            
            categories.forEach(category => {
                categoryFilterSelect.innerHTML += \`<option value="\${category}">🏷️ \${category}</option>\`;
                categorySelect.innerHTML += \`<option value="\${category}">\${category}</option>\`;
            });
        }

        // 渲染密码列表 - 添加历史记录按钮
        function renderPasswords() {
            const grid = document.getElementById('passwordsGrid');
            
            if (passwords.length === 0) {
                grid.innerHTML = \`
                    <div class="empty-state">
                        <div class="icon">🔑</div>
                        <h3>没有找到密码</h3>
                        <p>\${searchQuery || categoryFilter ? '尝试调整搜索条件或清空筛选' : '点击"添加密码"标签页开始管理您的密码吧！'}</p>
                    </div>
                \`;
                return;
            }
            
            grid.innerHTML = passwords.map(password => \`
                \${password.entryType === 'secret' ? \`
                <article class="password-card">
                    <header class="password-header">
                        <div class="site-icon" style="background: linear-gradient(135deg, #8b5cf6, #6366f1);">
                            <i class="fas fa-key"></i>
                        </div>
                        <div class="password-meta">
                            <h3>\${password.siteName}</h3>
                            <span class="secret-type-badge" style="margin-right: 0.4rem;">🔑 秘钥</span>
                            \${password.category ? \`<span class="category-badge">\${password.category}</span>\` : ''}
                        </div>
                    </header>

                    \${(password.secrets || []).map(s => \`
                        <div class="secret-entry">
                            <div class="secret-entry-info">
                                <div class="secret-entry-label"><i class="fas fa-tag"></i> \${s.label || '秘钥'}</div>
                                <div class="secret-entry-value" id="secret-val-\${s.id}" data-revealed="false">••••••••</div>
                            </div>
                            <div class="secret-entry-actions">
                                <button type="button" onclick="toggleSecretDisplay('\${password.id}', '\${s.id}')" title="显示/隐藏"><i class="fas fa-eye"></i></button>
                                <button type="button" onclick="copySecret('\${password.id}', '\${s.id}')" title="复制"><i class="fas fa-copy"></i></button>
                            </div>
                        </div>
                    \`).join('')}

                    \${password.username ? \`
                        <div class="password-field">
                            <label>👤 用户名/邮箱</label>
                            <div class="value">\${password.username}</div>
                        </div>
                    \` : ''}
                    \${password.password ? \`
                        <div class="password-field">
                            <label>🔑 登录密码</label>
                            <div class="value" id="pwd-\${password.id}">••••••••</div>
                        </div>
                    \` : ''}
                    \${password.url ? \`
                        <div class="password-field">
                            <label>🔗 网址</label>
                            <div class="value"><a href="\${password.url}" target="_blank" rel="noopener noreferrer">\${password.url}</a></div>
                        </div>
                    \` : ''}
                    \${password.notes ? \`
                        <div class="password-field">
                            <label>📝 备注</label>
                            <div class="value">\${password.notes}</div>
                        </div>
                    \` : ''}

                    <footer class="password-actions">
                        \${password.password ? \`
                        <button class="btn btn-secondary btn-sm" onclick="togglePasswordDisplay('\${password.id}')" type="button" title="显示/隐藏登录密码">
                            <i class="fas fa-eye"></i>
                        </button>
                        <button class="btn btn-secondary btn-sm" onclick="copyPassword('\${password.id}')" type="button" title="复制登录密码">
                            <i class="fas fa-copy"></i>
                        </button>
                        \` : ''}
                        <button class="btn btn-warning btn-sm" onclick="editPassword('\${password.id}')" type="button" title="编辑">
                            <i class="fas fa-edit"></i>
                        </button>
                        <button class="btn btn-danger btn-sm" onclick="deletePassword('\${password.id}')" type="button" title="删除">
                            <i class="fas fa-trash"></i>
                        </button>
                    </footer>
                </article>
                \` : \`
                <article class="password-card">
                    <header class="password-header">
                        <div class="site-icon">
                            <i class="fas fa-globe"></i>
                        </div>
                        <div class="password-meta">
                            <h3>\${password.siteName}</h3>
                            \${password.category ? \`<span class="category-badge">\${password.category}</span>\` : ''}
                        </div>
                    </header>
                    
                    <div class="password-field">
                        <label>👤 用户名</label>
                        <div class="value">\${password.username || ''}</div>
                    </div>
                    
                    <div class="password-field">
                        <label>🔑 密码</label>
                        <div class="value" id="pwd-\${password.id}">••••••••</div>
                    </div>
                    
                    \${password.url ? \`
                        <div class="password-field">
                            <label>🔗 网址</label>
                            <div class="value"><a href="\${password.url}" target="_blank" rel="noopener noreferrer">\${password.url}</a></div>
                        </div>
                    \` : ''}
                    
                    \${password.notes ? \`
                        <div class="password-field">
                            <label>📝 备注</label>
                            <div class="value">\${password.notes}</div>
                        </div>
                    \` : ''}
                    
                    <footer class="password-actions">
                        <button class="btn btn-secondary btn-sm" onclick="togglePasswordDisplay('\${password.id}')" type="button" title="显示/隐藏密码">
                            <i class="fas fa-eye"></i>
                        </button>
                        <button class="btn btn-secondary btn-sm" onclick="copyPassword('\${password.id}')" type="button" title="复制密码">
                            <i class="fas fa-copy"></i>
                        </button>
                        <button class="btn btn-info btn-sm" onclick="showPasswordHistory('\${password.id}')" type="button" title="查看历史">
                            <i class="fas fa-history"></i>
                        </button>
                        <button class="btn btn-warning btn-sm" onclick="editPassword('\${password.id}')" type="button" title="编辑">
                            <i class="fas fa-edit"></i>
                        </button>
                        <button class="btn btn-danger btn-sm" onclick="deletePassword('\${password.id}')" type="button" title="删除">
                            <i class="fas fa-trash"></i>
                        </button>
                    </footer>
                </article>
                \`}
            \`).join('');
        }

        // 显示密码历史记录
        async function showPasswordHistory(passwordId) {
            currentPasswordId = passwordId;
            try {
                const response = await fetch(\`/api/passwords/\${passwordId}/history\`, {
                    headers: {
                        'Authorization': 'Bearer ' + authToken
                    }
                });
                
                if (!response.ok) {
                    throw new Error('获取历史记录失败');
                }
                
                const data = await response.json();
                
                if (data.error) {
                    throw new Error(data.error);
                }
                
                renderPasswordHistory(data.history);
                document.getElementById('historyModal').classList.add('show');
            } catch (error) {
                console.error('获取密码历史失败:', error);
                showNotification('获取历史记录失败: ' + error.message, 'error');
            }
        }

        // 渲染密码历史记录 - 添加删除按钮
        function renderPasswordHistory(history) {
            const content = document.getElementById('historyContent');
            
            if (!history || history.length === 0) {
                content.innerHTML = \`
                    <div class="empty-history">
                        <div class="icon">📜</div>
                        <h4>暂无历史记录</h4>
                        <p>该密码尚未有变更记录</p>
                    </div>
                \`;
                return;
            }
            
            content.innerHTML = history.map(entry => \`
                <div class="history-item">
                    <div class="history-header">
                        <span class="history-date">
                            <i class="fas fa-clock"></i> 
                            \${new Date(entry.changedAt).toLocaleString('zh-CN')}
                        </span>
                        <div class="history-actions">
                            <button class="btn btn-success btn-sm" onclick="restorePassword('\${entry.passwordId}', '\${entry.id}')" type="button" title="恢复此密码">
                                <i class="fas fa-undo"></i> 恢复
                            </button>
                            <button class="btn btn-danger btn-sm" onclick="deleteHistoryEntry('\${entry.passwordId}', '\${entry.id}')" type="button" title="删除此历史记录">
                                <i class="fas fa-trash"></i> 删除
                            </button>
                        </div>
                    </div>
                    <div class="password-field">
                        <label>🔑 历史密码</label>
                        <div class="history-password">\${entry.oldPassword}</div>
                    </div>
                    <div class="password-field">
                        <label>📝 变更原因</label>
                        <div class="value">\${entry.reason === 'password_update' ? '密码更新' : entry.reason}</div>
                    </div>
                </div>
            \`).join('');
        }

        // 删除单个历史记录
        async function deleteHistoryEntry(passwordId, historyId) {
            if (!confirm('确定要删除这条历史记录吗？')) {
                return;
            }
            
            try {
                const response = await fetch('/api/passwords/delete-history', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({
                        passwordId: passwordId,
                        historyId: historyId
                    })
                });
                
                const result = await response.json();
                
                if (result.success) {
                    showNotification('历史记录已删除 🗑️');
                    // 重新加载历史记录
                    showPasswordHistory(passwordId);
                } else {
                    throw new Error(result.error || '删除失败');
                }
            } catch (error) {
                console.error('删除历史记录失败:', error);
                showNotification('删除历史记录失败: ' + error.message, 'error');
            }
        }

        // 删除所有历史记录
        async function deleteAllHistory() {
            if (!currentPasswordId) {
                showNotification('无法确定密码ID', 'error');
                return;
            }
            
            if (!confirm('确定要删除所有历史记录吗？此操作无法撤销。')) {
                return;
            }
            
            try {
                const response = await fetch('/api/passwords/delete-history', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({
                        passwordId: currentPasswordId,
                        historyId: 'all'
                    })
                });
                
                const result = await response.json();
                
                if (result.success) {
                    showNotification(result.message + ' 🗑️');
                    // 重新加载历史记录
                    showPasswordHistory(currentPasswordId);
                } else {
                    throw new Error(result.error || '删除失败');
                }
            } catch (error) {
                console.error('删除所有历史记录失败:', error);
                showNotification('删除所有历史记录失败: ' + error.message, 'error');
            }
        }

        // 恢复历史密码
        async function restorePassword(passwordId, historyId) {
            if (!confirm('确定要恢复到这个历史密码版本吗？当前密码将被替换。')) {
                return;
            }
            
            try {
                const response = await fetch('/api/passwords/restore', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({
                        passwordId: passwordId,
                        historyId: historyId
                    })
                });
                
                const result = await response.json();
                
                if (result.success) {
                    showNotification('密码已恢复到历史版本 🔄');
                    closeHistoryModal();
                    loadPasswords(currentPage, searchQuery, categoryFilter);
                } else {
                    throw new Error(result.error || '恢复失败');
                }
            } catch (error) {
                console.error('恢复密码失败:', error);
                showNotification('恢复密码失败: ' + error.message, 'error');
            }
        }

        // 关闭历史记录模态框
        function closeHistoryModal() {
            document.getElementById('historyModal').classList.remove('show');
            currentPasswordId = null;
        }

        // 渲染分页
        function renderPagination(pagination) {
            let container = document.getElementById('paginationContainer');
            if (!container) {
                // 创建分页容器
                container = document.createElement('div');
                container.id = 'paginationContainer';
                container.className = 'pagination-container';
                document.getElementById('passwordsGrid').parentNode.appendChild(container);
            }
            
            if (!pagination || pagination.totalPages <= 1) {
                container.innerHTML = '';
                return;
            }
            
            let paginationHTML = \`
                <div class="pagination">
                    <div class="pagination-info">
                        显示第 \${((pagination.page - 1) * pagination.limit) + 1}-\${Math.min(pagination.page * pagination.limit, pagination.total)} 条，共 \${pagination.total} 条
                    </div>
                    <div class="pagination-controls">
            \`;
            
            // 上一页按钮
            if (pagination.hasPrev) {
                paginationHTML += \`
                    <button class="btn btn-secondary btn-sm" onclick="loadPasswords(\${pagination.page - 1}, '\${searchQuery}', '\${categoryFilter}')" type="button">
                        <i class="fas fa-chevron-left"></i> 上一页
                    </button>
                \`;
            }
            
            // 页码按钮
            const startPage = Math.max(1, pagination.page - 2);
            const endPage = Math.min(pagination.totalPages, pagination.page + 2);
            
            if (startPage > 1) {
                paginationHTML += \`
                    <button class="btn btn-secondary btn-sm" onclick="loadPasswords(1, '\${searchQuery}', '\${categoryFilter}')" type="button">1</button>
                \`;
                if (startPage > 2) {
                    paginationHTML += \`<span class="pagination-ellipsis">...</span>\`;
                }
            }
            
            for (let i = startPage; i <= endPage; i++) {
                const isActive = i === pagination.page;
                paginationHTML += \`
                    <button class="btn \${isActive ? 'btn-primary' : 'btn-secondary'} btn-sm" 
                            onclick="loadPasswords(\${i}, '\${searchQuery}', '\${categoryFilter}')" 
                            type="button" \${isActive ? 'disabled' : ''}>
                        \${i}
                    </button>
                \`;
            }
            
            if (endPage < pagination.totalPages) {
                if (endPage < pagination.totalPages - 1) {
                    paginationHTML += \`<span class="pagination-ellipsis">...</span>\`;
                }
                paginationHTML += \`
                    <button class="btn btn-secondary btn-sm" onclick="loadPasswords(\${pagination.totalPages}, '\${searchQuery}', '\${categoryFilter}')" type="button">\${pagination.totalPages}</button>
                \`;
            }
            
            // 下一页按钮
            if (pagination.hasNext) {
                paginationHTML += \`
                    <button class="btn btn-secondary btn-sm" onclick="loadPasswords(\${pagination.page + 1}, '\${searchQuery}', '\${categoryFilter}')" type="button">
                        下一页 <i class="fas fa-chevron-right"></i>
                    </button>
                \`;
            }
            
            paginationHTML += \`
                    </div>
                </div>
            \`;
            
            container.innerHTML = paginationHTML;
        }

        // 更新分页信息
        function updatePaginationInfo(pagination) {
            console.log('分页信息:', pagination);
        }

        // 过滤密码 - 支持分页
        function filterPasswords() {
            const searchTerm = document.getElementById('searchInput').value;
            const categoryFilter = document.getElementById('categoryFilter').value;
            
            // 重置到第一页并重新加载
            loadPasswords(1, searchTerm, categoryFilter);
        }

        // 显示/隐藏密码
        async function togglePasswordDisplay(passwordId) {
            const element = document.getElementById(\`pwd-\${passwordId}\`);
            const button = event.target.closest('button');
            
            if (element.textContent === '••••••••') {
                try {
                    const response = await fetch(\`/api/passwords/\${passwordId}/reveal\`, {
                        headers: {
                            'Authorization': 'Bearer ' + authToken
                        }
                    });
                    
                    const data = await response.json();
                    element.textContent = data.password;
                    button.innerHTML = '<i class="fas fa-eye-slash"></i>';
                } catch (error) {
                    showNotification('获取密码失败', 'error');
                }
            } else {
                element.textContent = '••••••••';
                button.innerHTML = '<i class="fas fa-eye"></i>';
            }
        }

        // 复制密码
        async function copyPassword(passwordId) {
            try {
                const response = await fetch(\`/api/passwords/\${passwordId}/reveal\`, {
                    headers: {
                        'Authorization': 'Bearer ' + authToken
                    }
                });
                
                const data = await response.json();
                await navigator.clipboard.writeText(data.password);
                showNotification('密码已复制到剪贴板 📋');
            } catch (error) {
                showNotification('复制失败', 'error');
            }
        }

        // 编辑密码 - 改进版本，支持可选密码
        function editPassword(passwordId) {
            const password = passwords.find(p => p.id === passwordId);
            if (!password) return;
            
            editingPasswordId = passwordId;
            
            document.getElementById('siteName').value = password.siteName;
            document.getElementById('username').value = password.username || '';
            document.getElementById('password').value = ''; // 编辑时密码留空
            document.getElementById('category').value = password.category || '';
            document.getElementById('url').value = password.url || '';
            document.getElementById('notes').value = password.notes || '';

            // 二开：还原记录类型与秘钥条目
            const type = password.entryType === 'secret' ? 'secret' : 'password';
            setEntryType(type);
            clearSecretRows();
            if (type === 'secret' && Array.isArray(password.secrets)) {
                password.secrets.forEach(s => addSecretRow(s.label || '', '••••••••', s.id || ''));
            }
            
            document.getElementById('clearLoginPassword').checked = false;
            document.getElementById('clearPasswordWrap').classList.toggle(
                'hidden', !(type === 'secret' && password.password)
            );

            // 隐藏重复警告
            hideDuplicateWarning();

            // 切换到添加密码标签页
            switchTab('add-password');
            
            // 更新UI状态
            updateEditModeUI();
        }

        // 更新编辑模式UI
        function updateEditModeUI() {
            const submitBtn = document.getElementById('submitBtn');
            submitBtn.innerHTML = '<i class="fas fa-save"></i> 保存';
            // 必填标记、提示文案统一由 setEntryType 按类型+编辑状态处理
            setEntryType(currentEntryType);
        }

        // 一键清理重复：先预览数量，确认后再合并（秘钥集合不自动删除）
        async function dedupePasswords() {
            try {
                const previewRes = await fetch('/api/dedupe-passwords', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({ dryRun: true })
                });
                const preview = await previewRes.json();
                if (!previewRes.ok) throw new Error(preview.error || '预览失败');
                if (!preview.removed) {
                    showNotification('没有发现重复的账号记录 ✅');
                    return;
                }
                const lines = (preview.groups || [])
                    .map(g => g.domain + ' - ' + g.username + '（删除 ' + g.removedIds.length + ' 条）')
                    .join('\\n');
                if (!confirm('将合并 ' + preview.groups.length + ' 组重复账号，删除 ' + preview.removed + ' 条多余记录，每组保留更新时间最新的一条。秘钥集合不会被删除。\\n\\n' + lines + '\\n\\n确定继续吗？')) {
                    return;
                }
                const res = await fetch('/api/dedupe-passwords', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({ dryRun: false })
                });
                const result = await res.json();
                if (!res.ok) throw new Error(result.error || '清理失败');
                showNotification(result.message + ' ✅');
                loadPasswords(currentPage, searchQuery, categoryFilter);
            } catch (error) {
                showNotification('清理重复失败: ' + error.message, 'error');
            }
        }

        // 通用确认弹窗（自制模态框替代原生 confirm）
        function showConfirmModal(text) {
            return new Promise(function (resolve) {
                var modal = document.getElementById('confirmModal');
                document.getElementById('confirmModalText').textContent = text;
                modal.classList.add('show');
                function cleanup(result) {
                    modal.classList.remove('show');
                    document.getElementById('confirmModalOk').onclick = null;
                    document.getElementById('confirmModalCancel').onclick = null;
                    resolve(result);
                }
                document.getElementById('confirmModalOk').onclick = function () { cleanup(true); };
                document.getElementById('confirmModalCancel').onclick = function () { cleanup(false); };
            });
        }

        // 删除密码 - 支持分页
        async function deletePassword(passwordId) {
            if (!(await showConfirmModal('🗑️ 确定要删除这个密码吗？此操作无法撤销。'))) return;
            
            try {
                const response = await fetch(\`/api/passwords/\${passwordId}\`, {
                    method: 'DELETE',
                    headers: {
                        'Authorization': 'Bearer ' + authToken
                    }
                });
                
                if (response.ok) {
                    showNotification('密码已删除 🗑️');
                    // 重新加载当前页
                    loadPasswords(currentPage, searchQuery, categoryFilter);
                } else {
                    showNotification('删除失败', 'error');
                }
            } catch (error) {
                showNotification('删除失败', 'error');
            }
        }

        // 处理密码表单提交 - 改进版本，支持可选密码
        async function handlePasswordSubmit(e) {
            e.preventDefault();
            
            const formData = {
                siteName: document.getElementById('siteName').value,
                username: document.getElementById('username').value,
                category: document.getElementById('category').value,
                url: document.getElementById('url').value,
                notes: document.getElementById('notes').value,
                entryType: currentEntryType
            };

            // 秘钥集合：用户名/密码可选（平台登录账号）；编辑时密码留空保持不变，
            // 勾选「清除已保存的登录密码」才清空。账号密码类型按原规则。
            const passwordValue = document.getElementById('password').value;
            formData.username = formData.username.trim();
            if (currentEntryType === 'secret') {
                formData.secrets = collectSecrets();
                if (formData.secrets.length === 0) {
                    showNotification('请至少添加一个秘钥条目', 'warning');
                    return;
                }
                if (document.getElementById('clearLoginPassword').checked) {
                    formData.clearPassword = true;
                } else if (passwordValue || !editingPasswordId) {
                    formData.password = passwordValue;
                }
            } else if (passwordValue || !editingPasswordId) {
                formData.password = passwordValue;
            }
            
            // 如果是编辑模式，添加ID
            if (editingPasswordId) {
                formData.id = editingPasswordId;
            }
            
            try {
                const url = editingPasswordId ? \`/api/passwords/\${editingPasswordId}\` : '/api/passwords';
                const method = editingPasswordId ? 'PUT' : 'POST';
                
                const response = await fetch(url, {
                    method: method,
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify(formData)
                });
                
                if (response.ok) {
                    showNotification(editingPasswordId ? '密码已更新 ✅' : '密码已添加 ✅');
                    clearForm();
                    loadPasswords(currentPage, searchQuery, categoryFilter);
                    // 重新加载分类以包含新添加的分类
                    loadCategories();
                } else if (response.status === 409) {
                    // 处理重复冲突
                    const result = await response.json();
                    showDuplicateWarning(result.existing);
                    showNotification(result.message, 'warning');
                } else {
                    showNotification('保存失败', 'error');
                }
            } catch (error) {
                showNotification('保存失败', 'error');
            }
        }

        // 清空表单 - 改进版本
        function clearForm() {
            document.getElementById('passwordForm').reset();
            document.getElementById('lengthValue').textContent = '16';
            editingPasswordId = null;
            hideDuplicateWarning();
            // 二开：重置类型与秘钥行
            clearSecretRows();
            document.getElementById('clearLoginPassword').checked = false;
            document.getElementById('clearPasswordWrap').classList.add('hidden');
            setEntryType('password');
            
            // 重置UI状态
            updateEditModeUI();
        }

        // 生成密码
        async function generatePassword() {
            const options = {
                length: parseInt(document.getElementById('passwordLength').value),
                includeUppercase: document.getElementById('includeUppercase').checked,
                includeLowercase: document.getElementById('includeLowercase').checked,
                includeNumbers: document.getElementById('includeNumbers').checked,
                includeSymbols: document.getElementById('includeSymbols').checked
            };
            
            try {
                const response = await fetch('/api/generate-password', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify(options)
                });
                
                const data = await response.json();
                document.getElementById('password').value = data.password;
                document.getElementById('password').type = 'text';
                showNotification('强密码已生成 🎲');
            } catch (error) {
                showNotification('生成密码失败', 'error');
            }
        }

        // 切换密码可见性
        function togglePasswordVisibility(fieldId) {
            const field = document.getElementById(fieldId);
            const button = event.target.closest('button');
            const icon = button.querySelector('i');
            
            if (field.type === 'password') {
                field.type = 'text';
                icon.className = 'fas fa-eye-slash';
            } else {
                field.type = 'password';
                icon.className = 'fas fa-eye';
            }
        }

        // WebDAV测试连接
        async function testWebDAVConnection() {
            const config = {
                webdavUrl: document.getElementById('webdavUrl').value,
                username: document.getElementById('webdavUsername').value,
                password: document.getElementById('webdavPassword').value
            };
            
            if (!config.webdavUrl || !config.username || !config.password) {
                showNotification('请填写完整的WebDAV配置', 'error');
                return;
            }
            
            const button = event.target;
            const originalText = button.innerHTML;
            button.innerHTML = '<div class="loading"></div> 测试中...';
            button.disabled = true;
            
            try {
                const response = await fetch('/api/webdav/test', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify(config)
                });
                
                const result = await response.json();
                if (result.success) {
                    showNotification('✅ WebDAV连接成功！', 'success');
                } else {
                    showNotification(result.error || 'WebDAV连接失败', 'error');
                }
            } catch (error) {
                showNotification('WebDAV连接测试失败', 'error');
            } finally {
                button.innerHTML = originalText;
                button.disabled = false;
            }
        }

        // WebDAV配置管理
        async function saveWebDAVConfig() {
            const config = {
                webdavUrl: document.getElementById('webdavUrl').value,
                username: document.getElementById('webdavUsername').value,
                password: document.getElementById('webdavPassword').value
            };
            
            if (!config.webdavUrl || !config.username || !config.password) {
                showNotification('请填写完整的WebDAV配置', 'error');
                return;
            }
            
            try {
                const response = await fetch('/api/webdav/config', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify(config)
                });
                
                if (response.ok) {
                    showNotification('WebDAV配置已保存 ✅');
                } else {
                    showNotification('保存配置失败', 'error');
                }
            } catch (error) {
                showNotification('保存配置失败', 'error');
            }
        }

        async function loadWebDAVConfig() {
            try {
                const response = await fetch('/api/webdav/config', {
                    headers: {
                        'Authorization': 'Bearer ' + authToken
                    }
                });
                
                if (response.ok) {
                    const config = await response.json();
                    if (config.webdavUrl) {
                        document.getElementById('webdavUrl').value = config.webdavUrl;
                        document.getElementById('webdavUsername').value = config.username;
                        document.getElementById('webdavPassword').value = config.password;
                    }
                }
            } catch (error) {
                console.error('Failed to load WebDAV config:', error);
            }
        }

        async function loadWebDAVFiles() {
            try {
                const response = await fetch('/api/webdav/list', {
                    method: 'POST',
                    headers: {
                        'Authorization': 'Bearer ' + authToken
                    }
                });
                
                const result = await response.json();
                if (result.success) {
                    renderBackupFiles(result.files);
                } else {
                    showNotification(result.error || '获取文件列表失败', 'error');
                }
            } catch (error) {
                showNotification('获取文件列表失败', 'error');
            }
        }

        async function createWebDAVBackup() {
            const backupPassword = document.getElementById('backupPassword').value;
            if (!backupPassword) {
                showNotification('请设置备份密码', 'error');
                return;
            }
            
            try {
                const response = await fetch('/api/webdav/backup', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({ backupPassword })
                });
                
                const result = await response.json();
                if (result.success) {
                    showNotification(\`备份成功：\${result.filename} ☁️\`);
                    document.getElementById('backupPassword').value = '';
                    loadWebDAVFiles();
                } else {
                    showNotification(result.error || '备份失败', 'error');
                }
            } catch (error) {
                showNotification('备份失败', 'error');
            }
        }

        async function restoreWebDAVBackup(filename) {
            const restorePassword = prompt(\`请输入备份文件 \${filename} 的密码：\`);
            if (!restorePassword) return;
            
            if (!confirm(\`确定要从 \${filename} 恢复数据吗？\`)) return;
            
            try {
                const response = await fetch('/api/webdav/restore', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({
                        filename: filename,
                        restorePassword: restorePassword
                    })
                });
                
                const result = await response.json();
                if (result.success) {
                    showNotification(result.message + ' 🔄');
                    loadPasswords(currentPage, searchQuery, categoryFilter);
                } else {
                    showNotification(result.error || '恢复失败', 'error');
                }
            } catch (error) {
                showNotification('恢复失败', 'error');
            }
        }

        async function deleteWebDAVBackup(filename) {
            if (!confirm(\`确定要删除 \${filename} 吗？\`)) return;
            
            try {
                const response = await fetch('/api/webdav/delete', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({ filename: filename })
                });
                
                const result = await response.json();
                if (result.success) {
                    showNotification('删除成功 🗑️');
                    loadWebDAVFiles();
                } else {
                    showNotification(result.error || '删除失败', 'error');
                }
            } catch (error) {
                showNotification('删除失败', 'error');
            }
        }

        function renderBackupFiles(files) {
            const container = document.getElementById('backupFilesList');
            
            if (files.length === 0) {
                container.innerHTML = '<p class="text-center" style="color: #6b7280;">没有找到备份文件</p>';
                return;
            }
            
            container.innerHTML = files.map(file => \`
                <div class="backup-file">
                    <span>📁 \${file}</span>
                    <div class="backup-file-actions">
                        <button class="btn btn-success btn-sm" onclick="restoreWebDAVBackup('\${file}')" type="button">
                            <i class="fas fa-download"></i> 恢复
                        </button>
                        <button class="btn btn-danger btn-sm" onclick="deleteWebDAVBackup('\${file}')" type="button">
                            <i class="fas fa-trash"></i> 删除
                        </button>
                    </div>
                </div>
            \`).join('');
        }

        // 导出数据
        async function exportData() {
            const exportPassword = document.getElementById('exportPassword').value;
            if (!exportPassword) {
                showNotification('请设置导出密码', 'error');
                return;
            }
            
            try {
                const response = await fetch('/api/export-encrypted', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + authToken
                    },
                    body: JSON.stringify({ exportPassword })
                });
                
                const blob = await response.blob();
                const downloadUrl = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = downloadUrl;
                a.download = \`passwords-encrypted-export-\${new Date().toISOString().split('T')[0]}.json\`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                window.URL.revokeObjectURL(downloadUrl);
                
                showNotification('加密数据导出成功 📤');
                document.getElementById('exportPassword').value = '';
            } catch (error) {
                showNotification('导出失败', 'error');
            }
        }

        // 处理文件选择
        function handleFileSelect() {
            const fileInput = document.getElementById('importFile');
            selectedFile = fileInput.files[0];
            
            if (selectedFile) {
                const reader = new FileReader();
                reader.onload = function(e) {
                    try {
                        const data = JSON.parse(e.target.result);
                        if (data.encrypted) {
                            document.getElementById('encryptedImportForm').classList.remove('hidden');
                        } else {
                            showNotification('只支持加密文件导入', 'error');
                            fileInput.value = '';
                            selectedFile = null;
                        }
                    } catch (error) {
                        showNotification('文件格式错误', 'error');
                    }
                };
                reader.readAsText(selectedFile);
            }
        }

        // 导入数据
        async function importData() {
            if (!selectedFile) {
                showNotification('请选择文件', 'error');
                return;
            }
            
            const importPassword = document.getElementById('importPassword').value;
            if (!importPassword) {
                showNotification('请输入导入密码', 'error');
                return;
            }
            
            try {
                const reader = new FileReader();
                reader.onload = async function(e) {
                    const fileContent = e.target.result;
                    const data = JSON.parse(fileContent);
                    
                    const response = await fetch('/api/import-encrypted', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            'Authorization': 'Bearer ' + authToken
                        },
                        body: JSON.stringify({
                            encryptedData: data.data,
                            importPassword: importPassword
                        })
                    });
                    
                    const result = await response.json();
                    if (response.ok) {
                        showNotification(\`导入完成：成功 \${result.imported} 条，失败 \${result.errors} 条 📥\`);
                        document.getElementById('importFile').value = '';
                        document.getElementById('importPassword').value = '';
                        document.getElementById('encryptedImportForm').classList.add('hidden');
                        selectedFile = null;
                        loadPasswords(currentPage, searchQuery, categoryFilter);
                        // 重新加载分类以包含导入的分类
                        loadCategories();
                    } else {
                        showNotification(result.error || '导入失败', 'error');
                    }
                };
                reader.readAsText(selectedFile);
            } catch (error) {
                showNotification('导入失败：文件格式错误', 'error');
            }
        }

        // 登出
        async function logout() {
            try {
                await fetch('/api/auth/logout', {
                    method: 'POST',
                    headers: {
                        'Authorization': 'Bearer ' + authToken
                    }
                });
            } catch (error) {
                console.error('Logout error:', error);
            }
            
            localStorage.removeItem('authToken');
            authToken = null;
            currentUser = null;
            showAuthSection();
        }

        // 显示通知
        function showNotification(message, type = 'success') {
            const notification = document.createElement('div');
            notification.className = \`notification \${type}\`;
            
            const icons = {
                success: 'check-circle',
                error: 'exclamation-triangle',
                warning: 'exclamation-circle',
                info: 'info-circle'
            };
            
            notification.innerHTML = \`
                <i class="fas fa-\${icons[type] || icons.success}"></i>
                \${message}
            \`;
            
            document.body.appendChild(notification);
            
            setTimeout(() => {
                notification.classList.add('show');
            }, 100);
            
            setTimeout(() => {
                notification.classList.remove('show');
                setTimeout(() => {
                    if (document.body.contains(notification)) {
                        document.body.removeChild(notification);
                    }
                }, 300);
            }, 3000);
        }

        // 页面加载完成后初始化编辑模式UI
        document.addEventListener('DOMContentLoaded', function() {
            updateEditModeUI();
        });
    </script>
</body>
</html>`;
  return cachedHTML;
}
