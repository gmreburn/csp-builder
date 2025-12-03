/**
 * Source expression values for fetch directives
 */
export interface SourceExpression {
	/** 'none' - Block all sources for this directive */
	none?: boolean
	/** 'self' - Allow resources from the same origin */
	self?: boolean
	/** 'unsafe-inline' - Allow inline scripts/styles (not recommended) */
	unsafeInline?: boolean
	/** 'unsafe-eval' - Allow eval() and similar (not recommended) */
	unsafeEval?: boolean
	/** 'wasm-unsafe-eval' - Allow WebAssembly compilation */
	wasmUnsafeEval?: boolean
	/** 'unsafe-hashes' - Allow event handler attributes and style attributes with hashes */
	unsafeHashes?: boolean
	/** 'trusted-types-eval' - Allow eval with Trusted Types */
	trustedTypesEval?: boolean
	/** 'strict-dynamic' - Propagate trust to dynamically loaded scripts */
	strictDynamic?: boolean
	/** 'report-sample' - Include code sample in violation reports */
	reportSample?: boolean
	/** 'inline-speculation-rules' - Allow inline speculation rules */
	inlineSpeculationRules?: boolean
	/** Nonce values: 'nonce-<value>' */
	nonces?: string[]
	/** Hash values: '<algorithm>-<hash>' (e.g., 'sha256-...') */
	hashes?: string[]
	/** Host sources (URLs or domains) */
	hosts?: string[]
	/** Scheme sources (e.g., 'https:', 'data:', 'blob:') */
	schemes?: string[]
}

/**
 * Sandbox directive values
 */
export type SandboxValue =
	| 'allow-downloads'
	| 'allow-forms'
	| 'allow-modals'
	| 'allow-orientation-lock'
	| 'allow-pointer-lock'
	| 'allow-popups'
	| 'allow-popups-to-escape-sandbox'
	| 'allow-presentation'
	| 'allow-same-origin'
	| 'allow-scripts'
	| 'allow-top-navigation'
	| 'allow-top-navigation-by-user-activation'
	| 'allow-top-navigation-to-custom-protocols'

/**
 * Content Security Policy configuration
 */
export interface ContentSecurityPolicyConfig {
	// Fetch directives
	/** Fallback for all other fetch directives */
	'default-src'?: SourceExpression
	/** Valid sources for web workers and nested browsing contexts */
	'child-src'?: SourceExpression
	/** Valid sources for fetch, XMLHttpRequest, WebSocket, EventSource */
	'connect-src'?: SourceExpression
	/** Valid sources for fonts */
	'font-src'?: SourceExpression
	/** Valid sources for nested browsing contexts (frames) */
	'frame-src'?: SourceExpression
	/** Valid sources for images and favicons */
	'img-src'?: SourceExpression
	/** Valid sources for application manifests */
	'manifest-src'?: SourceExpression
	/** Valid sources for audio, video, and track elements */
	'media-src'?: SourceExpression
	/** Valid sources for object and embed elements */
	'object-src'?: SourceExpression
	/** Valid sources for prefetch and prerender (deprecated) */
	'prefetch-src'?: SourceExpression
	/** Valid sources for JavaScript and WebAssembly */
	'script-src'?: SourceExpression
	/** Valid sources for JavaScript script elements */
	'script-src-elem'?: SourceExpression
	/** Valid sources for JavaScript inline event handlers */
	'script-src-attr'?: SourceExpression
	/** Valid sources for stylesheets */
	'style-src'?: SourceExpression
	/** Valid sources for stylesheet elements and link elements */
	'style-src-elem'?: SourceExpression
	/** Valid sources for inline styles */
	'style-src-attr'?: SourceExpression
	/** Valid sources for Worker, SharedWorker, ServiceWorker */
	'worker-src'?: SourceExpression
	/** Valid sources for fenced frames (experimental) */
	'fenced-frame-src'?: SourceExpression

	// Document directives
	/** Restricts URLs for base element */
	'base-uri'?: SourceExpression
	/** Enables sandbox restrictions */
	sandbox?: SandboxValue[] | true

	// Navigation directives
	/** Restricts URLs for form submissions */
	'form-action'?: SourceExpression
	/** Specifies valid parents that may embed a page */
	'frame-ancestors'?: SourceExpression

	// Reporting directives
	/** Endpoint for CSP violation reports (deprecated, use report-to) */
	'report-uri'?: string | string[]
	/** Token identifying the reporting endpoint */
	'report-to'?: string

	// Other directives
	/** Allowlist of Trusted Types policies */
	'trusted-types'?: string[] | { policies: string[]; allowDuplicates?: boolean }
	/** Enforce Trusted Types for DOM XSS sinks */
	'require-trusted-types-for'?: 'script'
	/** Upgrade insecure requests to HTTPS */
	'upgrade-insecure-requests'?: boolean
	/** Prevent loading assets over HTTP when page uses HTTPS (deprecated) */
	'block-all-mixed-content'?: boolean
}

/**
 * Builds a Content-Security-Policy header value from a configuration object.
 *
 * @param config - The CSP configuration object
 * @returns The formatted CSP header value string
 *
 * @example
 * ```typescript
 * const csp = buildContentSecurityPolicy({
 *   "default-src": { self: true },
 *   "script-src": {
 *     self: true,
 *     unsafeInline: true,
 *     hosts: ["https://cdn.example.com"]
 *   },
 *   "img-src": { self: true, schemes: ["data:", "https:"] },
 *   "upgrade-insecure-requests": true
 * });
 * // Returns: "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.com; img-src 'self' data: https:; upgrade-insecure-requests"
 * ```
 */
export const buildContentSecurityPolicy = (
	config: ContentSecurityPolicyConfig,
): string => {
	const directives: string[] = []

	// Helper to build source expression values
	const buildSourceExpression = (expr: SourceExpression): string => {
		const values: string[] = []

		if (expr.none) {
			return "'none'"
		}

		// Keyword sources (must be quoted)
		if (expr.self) values.push("'self'")
		if (expr.unsafeInline) values.push("'unsafe-inline'")
		if (expr.unsafeEval) values.push("'unsafe-eval'")
		if (expr.wasmUnsafeEval) values.push("'wasm-unsafe-eval'")
		if (expr.unsafeHashes) values.push("'unsafe-hashes'")
		if (expr.trustedTypesEval) values.push("'trusted-types-eval'")
		if (expr.strictDynamic) values.push("'strict-dynamic'")
		if (expr.reportSample) values.push("'report-sample'")
		if (expr.inlineSpeculationRules) values.push("'inline-speculation-rules'")

		// Nonces (quoted)
		if (expr.nonces) {
			values.push(...expr.nonces.map((nonce) => `'nonce-${nonce}'`))
		}

		// Hashes (quoted)
		if (expr.hashes) {
			values.push(...expr.hashes.map((hash) => `'${hash}'`))
		}

		// Schemes (unquoted)
		if (expr.schemes) {
			values.push(...expr.schemes)
		}

		// Hosts (unquoted)
		if (expr.hosts) {
			values.push(...expr.hosts)
		}

		return values.join(' ')
	}

	// Process fetch directives
	const fetchDirectives: Array<keyof ContentSecurityPolicyConfig> = [
		'default-src',
		'child-src',
		'connect-src',
		'font-src',
		'frame-src',
		'img-src',
		'manifest-src',
		'media-src',
		'object-src',
		'prefetch-src',
		'script-src',
		'script-src-elem',
		'script-src-attr',
		'style-src',
		'style-src-elem',
		'style-src-attr',
		'worker-src',
		'fenced-frame-src',
		'base-uri',
		'form-action',
		'frame-ancestors',
	]

	for (const directive of fetchDirectives) {
		const value = config[directive]
		if (value && typeof value === 'object' && !Array.isArray(value)) {
			const expr = buildSourceExpression(value as SourceExpression)
			if (expr) {
				directives.push(`${directive} ${expr}`)
			}
		}
	}

	// Process sandbox directive
	if (config.sandbox !== undefined) {
		if (config.sandbox === true) {
			directives.push('sandbox')
		} else if (Array.isArray(config.sandbox)) {
			directives.push(`sandbox ${config.sandbox.join(' ')}`)
		}
	}

	// Process report-uri directive
	if (config['report-uri']) {
		const uris = Array.isArray(config['report-uri'])
			? config['report-uri']
			: [config['report-uri']]
		directives.push(`report-uri ${uris.join(' ')}`)
	}

	// Process report-to directive
	if (config['report-to']) {
		directives.push(`report-to ${config['report-to']}`)
	}

	// Process trusted-types directive
	if (config['trusted-types']) {
		if (Array.isArray(config['trusted-types'])) {
			directives.push(`trusted-types ${config['trusted-types'].join(' ')}`)
		} else {
			const policies = config['trusted-types'].policies.join(' ')
			const allowDuplicates = config['trusted-types'].allowDuplicates
				? " 'allow-duplicates'"
				: ''
			directives.push(`trusted-types ${policies}${allowDuplicates}`)
		}
	}

	// Process require-trusted-types-for directive
	if (config['require-trusted-types-for']) {
		directives.push(
			`require-trusted-types-for '${config['require-trusted-types-for']}'`,
		)
	}

	// Process upgrade-insecure-requests directive
	if (config['upgrade-insecure-requests']) {
		directives.push('upgrade-insecure-requests')
	}

	// Process block-all-mixed-content directive
	if (config['block-all-mixed-content']) {
		directives.push('block-all-mixed-content')
	}

	return directives.join('; ')
}
