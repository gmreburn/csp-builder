import { buildContentSecurityPolicy } from '../src/csp-builder'

// Example 1: Basic CSP with default-src
const basicCsp = buildContentSecurityPolicy({
	'default-src': { self: true },
})
console.log('Basic CSP:', basicCsp)
// Output: default-src 'self'

// Example 2: CSP with multiple directives
const multipleCsp = buildContentSecurityPolicy({
	'default-src': { self: true },
	'script-src': {
		self: true,
		hosts: ['https://cdn.example.com'],
	},
	'style-src': { self: true, unsafeInline: true },
	'img-src': { self: true, schemes: ['data:', 'https:'] },
	'object-src': { none: true },
})
console.log('\nMultiple directives CSP:', multipleCsp)

// Example 3: Using nonces for script security
const nonceCsp = buildContentSecurityPolicy({
	'script-src': {
		self: true,
		nonces: ['416d1177-4d12-4e3b-b7c9-f6c409789fb8'],
	},
	'style-src': {
		self: true,
		nonces: ['abc123def456'],
	},
})
console.log('\nNonce-based CSP:', nonceCsp)

// Example 4: Using hashes for inline scripts
const hashCsp = buildContentSecurityPolicy({
	'script-src': {
		self: true,
		hashes: [
			'sha256-cd9827ad4f5e9f8f87f3f3e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5',
			'sha384-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz',
		],
	},
})
console.log('\nHash-based CSP:', hashCsp)

// Example 5: Strict CSP with strict-dynamic
const strictCsp = buildContentSecurityPolicy({
	'script-src': {
		strictDynamic: true,
		nonces: ['random-nonce-value'],
		unsafeInline: true, // Ignored when strict-dynamic is present
	},
	'object-src': { none: true },
	'base-uri': { none: true },
})
console.log('\nStrict CSP:', strictCsp)

// Example 6: CSP with WebAssembly support
const wasmCsp = buildContentSecurityPolicy({
	'script-src': {
		self: true,
		wasmUnsafeEval: true, // Allow WebAssembly compilation
	},
})
console.log('\nWebAssembly CSP:', wasmCsp)

// Example 7: CSP with reporting
const reportingCsp = buildContentSecurityPolicy({
	'default-src': { self: true },
	'script-src': { self: true, reportSample: true },
	'report-uri': 'https://example.com/csp-reports',
	'report-to': 'csp-endpoint',
})
console.log('\nReporting CSP:', reportingCsp)

// Example 8: Sandbox directive
const sandboxCsp = buildContentSecurityPolicy({
	sandbox: ['allow-scripts', 'allow-same-origin', 'allow-forms'],
})
console.log('\nSandbox CSP:', sandboxCsp)

// Example 9: Trusted Types enforcement
const trustedTypesCsp = buildContentSecurityPolicy({
	'require-trusted-types-for': 'script',
	'trusted-types': {
		policies: ['default', 'myPolicy'],
		allowDuplicates: true,
	},
})
console.log('\nTrusted Types CSP:', trustedTypesCsp)

// Example 10: Frame ancestors control
const frameAncestorsCsp = buildContentSecurityPolicy({
	'frame-ancestors': {
		hosts: ['https://trusted-embedder.com', 'https://another-trusted.com'],
	},
})
console.log('\nFrame Ancestors CSP:', frameAncestorsCsp)

// Example 11: Comprehensive production-ready CSP
const productionCsp = buildContentSecurityPolicy({
	'default-src': { self: true },
	'script-src': {
		self: true,
		hosts: ['https://cdn.example.com', 'https://analytics.example.com'],
		strictDynamic: true,
		nonces: ['RUNTIME_GENERATED_NONCE'],
	},
	'style-src': {
		self: true,
		hosts: ['https://cdn.example.com'],
		unsafeInline: true,
	},
	'img-src': {
		self: true,
		schemes: ['data:', 'https:'],
		hosts: ['https://images.example.com'],
	},
	'font-src': {
		self: true,
		schemes: ['data:'],
		hosts: ['https://fonts.gstatic.com'],
	},
	'connect-src': {
		self: true,
		hosts: ['https://api.example.com', 'https://analytics.example.com'],
	},
	'media-src': { self: true },
	'object-src': { none: true },
	'frame-src': { self: true },
	'worker-src': { self: true },
	'manifest-src': { self: true },
	'base-uri': { self: true },
	'form-action': { self: true },
	'frame-ancestors': { none: true },
	'upgrade-insecure-requests': true,
	'block-all-mixed-content': true,
	'report-uri': 'https://example.com/csp-violation-report',
	'report-to': 'csp-endpoint',
})
console.log('\n\nProduction CSP:')
console.log(productionCsp)

// Example 12: Different script-src granularity
const granularScriptCsp = buildContentSecurityPolicy({
	'script-src': { self: true }, // Fallback for both elem and attr
	'script-src-elem': {
		// Only for <script> elements
		self: true,
		hosts: ['https://cdn.example.com'],
	},
	'script-src-attr': { none: true }, // Block all inline event handlers
})
console.log('\nGranular Script CSP:', granularScriptCsp)

// Example 13: Different style-src granularity
const granularStyleCsp = buildContentSecurityPolicy({
	'style-src': { self: true },
	'style-src-elem': {
		// For <style> elements and <link rel="stylesheet">
		self: true,
		hosts: ['https://cdn.example.com'],
	},
	'style-src-attr': { unsafeInline: true }, // Allow inline style attributes
})
console.log('\nGranular Style CSP:', granularStyleCsp)

// Example 14: Inline speculation rules (for prerendering)
const speculationRulesCsp = buildContentSecurityPolicy({
	'script-src': {
		self: true,
		inlineSpeculationRules: true,
	},
})
console.log('\nSpeculation Rules CSP:', speculationRulesCsp)
