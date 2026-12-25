# Only signed, server-generated values are interpolated.
default_type text/html;
if ($decision = challenge) {
    add_header Cache-Control "private, no-store" always;
    add_header Referrer-Policy no-referrer always;
    add_header Content-Security-Policy "default-src 'none'; style-src 'nonce-$request_id'; script-src 'nonce-$request_id'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'" always;
    return 403 '<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Browser verification · MirsOx</title>
<style nonce="$request_id">
body{font:16px/1.55 system-ui;background:#f6f8fc;color:#17223b;display:grid;place-items:center;margin:0;min-height:100vh}
main{width:min(82%,26rem);padding:2rem}small{color:#4055c0;font-weight:700;letter-spacing:.12em}
h1{font-size:1.65rem;line-height:1.2}p{color:#536383}a{color:#4055c0}
</style></head><body><main><small>SECURITY CHECK</small>
<h1>Checking your browser</h1>
<p id="progress" role="status">Please wait while we verify this visit.</p>
<noscript>This site requires JavaScript and cookies for verification.</noscript>
<a id="retry" href="" hidden>Try again</a></main>
<script nonce="$request_id" data-ticket="$waf_ticket">
(async()=>{
  const key="waf-check-time";
  try {
    if(Date.now()-Number(sessionStorage.getItem(key))<5000)throw Error();
    const result=await fetch("/_waf_verify",{method:"POST",redirect:"error",headers:{"X-Waf-Ticket":document.currentScript.dataset.ticket}});
    if(result.status!==204)throw Error();
    sessionStorage.setItem(key,String(Date.now()));
    location.reload();
  }catch{
    document.getElementById("progress").textContent="Verification could not finish. Enable cookies and try again in a few seconds.";
    document.getElementById("retry").hidden=false;
  }
})();
</script></body></html>';
}
