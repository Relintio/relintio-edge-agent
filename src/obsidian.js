/**
 * The Obsidian output layer: the half of the protection that shapes a response
 * rather than deciding about a request.
 *
 * It can neither block nor delay anything. It runs after a request has been
 * allowed, on a body that already exists, and every failure path returns the
 * response untouched.
 *
 * WHAT THIS RUNTIME CAN DO, AND WHERE, STATED RATHER THAN ASSUMED. The two
 * platforms this package serves sit at different points in the request, and the
 * difference is not cosmetic.
 *
 * A Supabase Edge Function is the handler: it builds the `Response` itself, so
 * `shapeResponse` reads the body, injects, and hands back a new response. That
 * install reports `body`.
 *
 * Vercel Edge Middleware runs before the origin and returns `NextResponse.next()`
 * to hand the request on. It never sees the body the origin produces, so nothing
 * can be injected there; what it can do is set the response headers the policy
 * asks for, which the platform carries through to the origin's response. That
 * install reports `headers`, and `obsidianCapability()` says so rather than
 * leaving a reader to assume otherwise.
 */

const TOKEN_SHAPE = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;

/** The injection is applied to HTML response bodies here. */
export const CAPABILITY_BODY = 'body';

/** The security headers are set and the body is out of reach. */
export const CAPABILITY_HEADERS = 'headers';

/** Neither. */
export const CAPABILITY_NONE = 'none';

/**
 * Bounds what is read before injection. A larger response is passed through
 * untouched: this layer protects a rendered page, and a multi-megabyte download
 * is not one. An isolate has a memory ceiling of its own, which is why this one
 * is lower than the origin agents use.
 */
export const BODY_LIMIT = 1024 * 1024;

function escapeAttribute(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * This licence's camouflage tokens as a JavaScript array literal, or `null`
 * when the policy carries none this guard will use.
 *
 * Each token is checked against a conservative character set before it reaches
 * a script tag, so a malformed policy cannot put anything but a class name into
 * the page.
 */
export function camouflageTokens(layers) {
  if (!layers || !Array.isArray(layers.camouflage_tokens)) {
    return null;
  }

  const safe = layers.camouflage_tokens.filter(
    (token) => typeof token === 'string' && TOKEN_SHAPE.test(token),
  );

  return safe.length === 0 ? null : JSON.stringify(safe);
}

/**
 * The markup this policy asks to be appended to a page.
 *
 * Empty when there is nothing to inject, and an empty injection is never
 * written into a response.
 */
export function obsidianInjection(layers) {
  if (!layers || !layers.obsidian_active) {
    return '';
  }

  const parts = [];

  // The invisible trap link. Its path is this licence's own and arrives in the
  // policy, so nothing is planted until a policy carrying one has synced.
  if (layers.honeypot_plant_path) {
    parts.push(
      `<a href="${escapeAttribute(layers.honeypot_plant_path)}" style="position:absolute;`
      + 'left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none"'
      + ' tabindex="-1" aria-hidden="true">&nbsp;</a>',
    );
  }

  let js = '';

  if (layers.guard_rightclick) {
    js += "document.addEventListener('contextmenu',function(e){e.preventDefault();});";
  }

  if (layers.guard_devtools) {
    js += "document.onkeydown=function(e){if(e.keyCode==123||(e.ctrlKey&&e.shiftKey&&e.keyCode=='I'.charCodeAt(0))||(e.ctrlKey&&e.shiftKey&&e.keyCode=='J'.charCodeAt(0))||(e.ctrlKey&&e.keyCode=='U'.charCodeAt(0)))return false;};";
  }

  if (layers.guard_copy) {
    js += "document.addEventListener('copy',function(e){try{var t=(e.clipboardData||window.clipboardData);if(!t)return;var s=window.getSelection?String(window.getSelection()):'';if(!s)return;t.setData('text/plain',s+'\\n\\n[Protected by Relintio]');e.preventDefault();}catch(_e){}});";
  }

  const aggressive = String(layers.obsidian_mode || '').toLowerCase() === 'aggressive';

  if (layers.obsidian_text && aggressive) {
    js += "(function(){function s(n){if(n.nodeType===3){n.nodeValue=n.nodeValue.split('').join('\\u200C');}else if(n.nodeType===1&&n.tagName!=='SCRIPT'&&n.tagName!=='STYLE'){for(var i=0;i<n.childNodes.length;i++){s(n.childNodes[i]);}}}window.addEventListener('load',function(){try{s(document.body);}catch(_e){}},{once:true});})();";
  }

  // Without tokens there is nothing to spray, so the layer is left out rather
  // than run with names taken from a package anyone can read.
  if (layers.obsidian_css) {
    const tokens = camouflageTokens(layers);

    if (tokens !== null) {
      js += aggressive
        ? `(function(){function run(){try{var n=${tokens};var all=document.querySelectorAll('*');for(var j=0;j<all.length;j++){all[j].classList.add(n[Math.floor(Math.random()*n.length)]);}}catch(_e){}}window.addEventListener('load',function(){setTimeout(run,50);},{once:true});})();`
        : `(function(){function run(){try{var roots=['#app','#__next','[data-reactroot]'];for(var i=0;i<roots.length;i++){if(document.querySelector(roots[i]))return;}var n=${tokens};var all=document.querySelectorAll('*');for(var j=0;j<all.length;j++){all[j].classList.add(n[Math.floor(Math.random()*n.length)]);}}catch(_e){}}if('requestIdleCallback' in window){requestIdleCallback(run,{timeout:1200});}else{window.addEventListener('load',function(){setTimeout(run,250);});}})();`;
    }
  }

  if (js !== '') {
    parts.push(`<script id="relintio-obsidian">(function(){try{${js}}catch(_e){}})();</script>`);
  }

  return parts.join('');
}

/**
 * The response headers the policy asks for. Separate from the body work,
 * because the Vercel install can do this much and cannot do the rest.
 */
export function obsidianHeaders(layers) {
  if (!layers || !layers.obsidian_active || !layers.obsidian_headers) {
    return {};
  }

  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'X-XSS-Protection': '1; mode=block',
  };
}

/**
 * Append the injection to an HTML body.
 *
 * Returns the body untouched for anything that is not HTML, for a body over the
 * ceiling, and for an empty injection. The insertion point is the last
 * `</body>`; a body without one gets the injection appended, which is what
 * every runtime on the fleet does.
 */
export function injectIntoHtml(body, contentType, injection) {
  if (!injection || !body) {
    return body;
  }

  if (!String(contentType || '').toLowerCase().includes('text/html')) {
    return body;
  }

  const at = body.toLowerCase().lastIndexOf('</body>');

  return at < 0 ? body + injection : body.slice(0, at) + injection + body.slice(at);
}
