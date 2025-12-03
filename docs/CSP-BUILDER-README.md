# CSP Builder

A comprehensive TypeScript library for building Content Security Policy (CSP) headers based on the [MDN Web Docs CSP specification](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy).

## Features

- ✅ **Complete CSP directive support** - All fetch, document, navigation, reporting, and other directives
- ✅ **Type-safe** - Full TypeScript support with detailed interfaces
- ✅ **MDN-compliant** - Uses official MDN terminology and structure
- ✅ **Modern CSP features** - Nonces, hashes, strict-dynamic, Trusted Types, and more
- ✅ **Well-tested** - Comprehensive test suite
- ✅ **Zero dependencies** - Lightweight and focused

## Installation

```bash
npm install csp-builder
# or
pnpm add csp-builder
# or
yarn add csp-builder
```

## Quick Start

```typescript
import { buildContentSecurityPolicy } from 'csp-builder';

const csp = buildContentSecurityPolicy({
  "default-src": { self: true },
  "script-src": {
    self: true,
    hosts: ["https://cdn.example.com"]
  },
  "style-src": { self: true, unsafeInline: true },
  "img-src": { self: true, schemes: ["data:", "https:"] },
  "object-src": { none: true },
  "upgrade-insecure-requests": true
});

console.log(csp);
// Output: default-src 'self'; script-src 'self' https://cdn.example.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; object-src 'none'; upgrade-insecure-requests
```

## Supported Directives

### Fetch Directives

Controls where resources can be loaded from:

- `default-src` - Fallback for all other fetch directives
- `child-src` - Web workers and nested browsing contexts
- `connect-src` - Script interfaces (fetch, XMLHttpRequest, WebSocket, EventSource)
- `font-src` - Fonts loaded via @font-face
- `frame-src` - Nested browsing contexts (frames/iframes)
- `img-src` - Images and favicons
- `manifest-src` - Application manifests
- `media-src` - Audio, video, and track elements
- `object-src` - Object and embed elements
- `script-src` - JavaScript and WebAssembly
- `script-src-elem` - JavaScript script elements
- `script-src-attr` - JavaScript inline event handlers
- `style-src` - Stylesheets
- `style-src-elem` - Stylesheet elements and link elements
- `style-src-attr` - Inline styles
- `worker-src` - Worker, SharedWorker, ServiceWorker
- `fenced-frame-src` - Fenced frames (experimental)

### Document Directives

- `base-uri` - Restricts URLs for base element
- `sandbox` - Enables sandbox restrictions

### Navigation Directives

- `form-action` - Restricts URLs for form submissions
- `frame-ancestors` - Valid parents that may embed a page

### Reporting Directives

- `report-uri` - URL for CSP violation reports (deprecated)
- `report-to` - Token identifying the reporting endpoint

### Other Directives

- `trusted-types` - Trusted Types policy allowlist
- `require-trusted-types-for` - Enforce Trusted Types
- `upgrade-insecure-requests` - Upgrade HTTP to HTTPS
- `block-all-mixed-content` - Block mixed content (deprecated)

## Source Expression Values

All fetch directives support these source expression values:

### Keywords (quoted)

```typescript
{
  none: true,              // Block all sources: 'none'
  self: true,              // Same origin: 'self'
  unsafeInline: true,      // Allow inline scripts/styles: 'unsafe-inline'
  unsafeEval: true,        // Allow eval(): 'unsafe-eval'
  wasmUnsafeEval: true,    // Allow WebAssembly: 'wasm-unsafe-eval'
  unsafeHashes: true,      // Allow hashed event handlers: 'unsafe-hashes'
  trustedTypesEval: true,  // Allow eval with Trusted Types: 'trusted-types-eval'
  strictDynamic: true,     // Propagate trust: 'strict-dynamic'
  reportSample: true,      // Include code sample in reports: 'report-sample'
  inlineSpeculationRules: true  // Allow speculation rules: 'inline-speculation-rules'
}
```

### Nonces

```typescript
{
  nonces: ["416d1177-4d12-4e3b-b7c9-f6c409789fb8"]
  // Output: 'nonce-416d1177-4d12-4e3b-b7c9-f6c409789fb8'
}
```

### Hashes

```typescript
{
  hashes: ["sha256-abc123", "sha384-def456"]
  // Output: 'sha256-abc123' 'sha384-def456'
}
```

### Host Sources (unquoted)

```typescript
{
  hosts: [
    "https://cdn.example.com",
    "https://*.example.com",
    "example.com:443"
  ]
}
```

### Scheme Sources (unquoted)

```typescript
{
  schemes: ["https:", "data:", "blob:"]
}
```

## Examples

### Basic CSP

```typescript
const csp = buildContentSecurityPolicy({
  "default-src": { self: true }
});
// default-src 'self'
```

### Nonce-based CSP (Recommended)

```typescript
const nonce = generateRandomNonce(); // Your nonce generation logic

const csp = buildContentSecurityPolicy({
  "script-src": {
    nonces: [nonce],
    strictDynamic: true
  },
  "object-src": { none: true },
  "base-uri": { none: true }
});
// script-src 'nonce-...' 'strict-dynamic'; object-src 'none'; base-uri 'none'
```

### WebAssembly Support

```typescript
const csp = buildContentSecurityPolicy({
  "script-src": {
    self: true,
    wasmUnsafeEval: true
  }
});
// script-src 'self' 'wasm-unsafe-eval'
```

### Trusted Types Enforcement

```typescript
const csp = buildContentSecurityPolicy({
  "require-trusted-types-for": "script",
  "trusted-types": {
    policies: ["default", "myPolicy"],
    allowDuplicates: true
  }
});
// require-trusted-types-for 'script'; trusted-types default myPolicy 'allow-duplicates'
```

### Frame Ancestors Control

```typescript
const csp = buildContentSecurityPolicy({
  "frame-ancestors": {
    hosts: ["https://trusted-embedder.com"]
  }
});
// frame-ancestors https://trusted-embedder.com
```

### Sandbox Restrictions

```typescript
const csp = buildContentSecurityPolicy({
  sandbox: ["allow-scripts", "allow-same-origin"]
});
// sandbox allow-scripts allow-same-origin
```

### Granular Script Control

```typescript
const csp = buildContentSecurityPolicy({
  "script-src-elem": {  // <script> elements
    self: true,
    hosts: ["https://cdn.example.com"]
  },
  "script-src-attr": { none: true }  // No inline event handlers
});
// script-src-elem 'self' https://cdn.example.com; script-src-attr 'none'
```

### Comprehensive Production CSP

```typescript
const csp = buildContentSecurityPolicy({
  "default-src": { self: true },
  "script-src": {
    self: true,
    strictDynamic: true,
    nonces: [generateNonce()]
  },
  "style-src": {
    self: true,
    hosts: ["https://cdn.example.com"]
  },
  "img-src": {
    self: true,
    schemes: ["data:", "https:"],
    hosts: ["https://images.example.com"]
  },
  "font-src": {
    self: true,
    schemes: ["data:"],
    hosts: ["https://fonts.gstatic.com"]
  },
  "connect-src": {
    self: true,
    hosts: ["https://api.example.com"]
  },
  "object-src": { none: true },
  "base-uri": { self: true },
  "form-action": { self: true },
  "frame-ancestors": { none: true },
  "upgrade-insecure-requests": true,
  "report-to": "csp-endpoint"
});
```

## Usage with Express

```typescript
import express from 'express';
import { buildContentSecurityPolicy } from 'csp-builder';

const app = express();

app.use((req, res, next) => {
  const csp = buildContentSecurityPolicy({
    "default-src": { self: true },
    "script-src": { self: true },
    "style-src": { self: true, unsafeInline: true }
  });
  
  res.setHeader('Content-Security-Policy', csp);
  next();
});
```

## Usage with Next.js

```typescript
// next.config.js
import { buildContentSecurityPolicy } from 'csp-builder';

const csp = buildContentSecurityPolicy({
  "default-src": { self: true },
  "script-src": {
    self: true,
    unsafeEval: true, // Next.js requires this in development
    unsafeInline: true
  }
});

module.exports = {
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          {
            key: 'Content-Security-Policy',
            value: csp
          }
        ]
      }
    ];
  }
};
```

## Best Practices

1. **Use nonces or hashes** instead of `'unsafe-inline'`
2. **Avoid `'unsafe-eval'`** unless absolutely necessary
3. **Use `'strict-dynamic'`** with nonces for modern browsers
4. **Set `'none'` for unused directives** like `object-src`
5. **Use `upgrade-insecure-requests`** to enforce HTTPS
6. **Implement CSP reporting** to monitor violations
7. **Test thoroughly** before deploying to production
8. **Start with `Content-Security-Policy-Report-Only`** header for testing

## TypeScript Support

All types are exported for your convenience:

```typescript
import type {
  ContentSecurityPolicyConfig,
  SourceExpression,
  SandboxValue
} from 'csp-builder';
```

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## License

MIT

## References

- [MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy)
- [CSP Level 3 Specification](https://www.w3.org/TR/CSP3/)
- [Google's CSP Guide](https://csp.withgoogle.com/)
