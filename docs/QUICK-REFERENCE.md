# CSP Builder - Quick Reference

## Basic Usage

```typescript
import { buildContentSecurityPolicy } from 'csp-builder';

const csp = buildContentSecurityPolicy({
  "default-src": { self: true }
});
```

## Common Patterns

### 1. Basic Secure CSP
```typescript
{
  "default-src": { self: true },
  "object-src": { none: true },
  "upgrade-insecure-requests": true
}
```

### 2. Nonce-Based (Recommended)
```typescript
{
  "script-src": {
    strictDynamic: true,
    nonces: ["RANDOM-NONCE"]
  },
  "object-src": { none: true }
}
```

### 3. Allow CDN
```typescript
{
  "default-src": { self: true },
  "script-src": {
    self: true,
    hosts: ["https://cdn.example.com"]
  }
}
```

### 4. Images from Anywhere
```typescript
{
  "img-src": {
    self: true,
    schemes: ["https:", "data:"]
  }
}
```

## Directive Quick Reference

| Directive | Purpose | Common Values |
|-----------|---------|---------------|
| `default-src` | Fallback for all | `{ self: true }` |
| `script-src` | JavaScript | `{ self: true, nonces: [...] }` |
| `style-src` | CSS | `{ self: true, unsafeInline: true }` |
| `img-src` | Images | `{ self: true, schemes: ["data:", "https:"] }` |
| `font-src` | Fonts | `{ self: true, hosts: ["https://fonts.gstatic.com"] }` |
| `connect-src` | AJAX/fetch | `{ self: true, hosts: ["https://api.example.com"] }` |
| `object-src` | Plugins | `{ none: true }` (recommended) |
| `frame-src` | Iframes | `{ self: true }` |
| `media-src` | Audio/Video | `{ self: true }` |
| `base-uri` | Base element | `{ self: true }` |
| `form-action` | Form targets | `{ self: true }` |
| `frame-ancestors` | Embedding | `{ none: true }` or `{ hosts: [...] }` |

## Source Expression Keywords

| Keyword | Purpose | When to Use |
|---------|---------|-------------|
| `none` | Block all | Always for unused directives |
| `self` | Same origin | Almost always needed |
| `unsafeInline` | Inline code | ⚠️ Avoid if possible |
| `unsafeEval` | eval() | ⚠️ Avoid if possible |
| `wasmUnsafeEval` | WebAssembly | When using WASM |
| `strictDynamic` | Dynamic scripts | With nonces (modern approach) |
| `nonces` | Nonce values | ✅ Recommended for scripts/styles |
| `hashes` | Hash values | Alternative to nonces |

## Integration Examples

### Express.js
```typescript
app.use((req, res, next) => {
  const csp = buildContentSecurityPolicy({
    "default-src": { self: true }
  });
  res.setHeader('Content-Security-Policy', csp);
  next();
});
```

### Next.js (next.config.js)
```typescript
const csp = buildContentSecurityPolicy({
  "default-src": { self: true },
  "script-src": { self: true, unsafeEval: true, unsafeInline: true }
});

module.exports = {
  async headers() {
    return [{
      source: '/:path*',
      headers: [{ key: 'Content-Security-Policy', value: csp }]
    }];
  }
};
```

### Node.js HTTP Server
```typescript
import http from 'http';

http.createServer((req, res) => {
  const csp = buildContentSecurityPolicy({
    "default-src": { self: true }
  });
  res.setHeader('Content-Security-Policy', csp);
  // ... rest of response
}).listen(3000);
```

## Best Practices Checklist

- ✅ Use `default-src 'self'` as baseline
- ✅ Set `object-src 'none'` to prevent plugins
- ✅ Use nonces or hashes instead of `'unsafe-inline'`
- ✅ Avoid `'unsafe-eval'` unless absolutely necessary
- ✅ Enable `upgrade-insecure-requests`
- ✅ Use `'strict-dynamic'` with nonces for modern browsers
- ✅ Set `frame-ancestors` to control embedding
- ✅ Implement CSP reporting
- ✅ Test with `Content-Security-Policy-Report-Only` first
- ✅ Monitor violations in production

## Common Gotchas

1. **Order doesn't matter** - CSP uses most restrictive policy
2. **Quotes matter** - Keywords need quotes (`'self'`), hosts don't (`https://example.com`)
3. **Schemes need colon** - Use `https:` not `https`
4. **Fallback chain** - `default-src` → specific directive → block
5. **Multiple policies** - Most restrictive wins

## Security Levels

### Level 1: Basic (Better than nothing)
```typescript
{ "default-src": { self: true } }
```

### Level 2: Moderate (Good baseline)
```typescript
{
  "default-src": { self: true },
  "script-src": { self: true },
  "style-src": { self: true, unsafeInline: true },
  "object-src": { none: true },
  "upgrade-insecure-requests": true
}
```

### Level 3: Strong (Recommended)
```typescript
{
  "default-src": { self: true },
  "script-src": { strictDynamic: true, nonces: ["..."] },
  "object-src": { none: true },
  "base-uri": { none: true },
  "upgrade-insecure-requests": true,
  "frame-ancestors": { none: true }
}
```

## Troubleshooting

**Problem**: Scripts not loading
- Check `script-src` includes source
- Verify nonce matches if using nonces
- Check browser console for violations

**Problem**: Styles not applying
- Check `style-src` directive
- May need `'unsafe-inline'` for some frameworks
- Consider using nonces for inline styles

**Problem**: Images not showing
- Check `img-src` directive
- Add `data:` scheme if using data URIs
- Add `https:` for HTTPS images

**Problem**: AJAX requests failing
- Check `connect-src` directive
- Add API domain to hosts
- Check for WebSocket connections (`ws:` / `wss:`)
