import { describe, expect, it } from 'vitest'
import { buildContentSecurityPolicy } from './csp-builder'

describe('buildContentSecurityPolicy', () => {
	it('should build a basic CSP with default-src', () => {
		const csp = buildContentSecurityPolicy({
			'default-src': { self: true },
		})
		expect(csp).toBe("default-src 'self'")
	})

	it('should handle none directive', () => {
		const csp = buildContentSecurityPolicy({
			'object-src': { none: true },
		})
		expect(csp).toBe("object-src 'none'")
	})

	it('should handle multiple source expressions', () => {
		const csp = buildContentSecurityPolicy({
			'script-src': {
				self: true,
				unsafeInline: true,
				unsafeEval: true,
				hosts: ['https://cdn.example.com', 'https://api.example.com'],
			},
		})
		expect(csp).toBe(
			"script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.example.com https://api.example.com",
		)
	})

	it('should handle schemes', () => {
		const csp = buildContentSecurityPolicy({
			'img-src': {
				self: true,
				schemes: ['data:', 'https:'],
			},
		})
		expect(csp).toBe("img-src 'self' data: https:")
	})

	it('should handle nonces', () => {
		const csp = buildContentSecurityPolicy({
			'script-src': {
				nonces: ['416d1177-4d12-4e3b-b7c9-f6c409789fb8'],
			},
		})
		expect(csp).toBe("script-src 'nonce-416d1177-4d12-4e3b-b7c9-f6c409789fb8'")
	})

	it('should handle hashes', () => {
		const csp = buildContentSecurityPolicy({
			'script-src': {
				hashes: ['sha256-abc123', 'sha384-def456'],
			},
		})
		expect(csp).toBe("script-src 'sha256-abc123' 'sha384-def456'")
	})

	it('should handle multiple fetch directives', () => {
		const csp = buildContentSecurityPolicy({
			'default-src': { self: true },
			'script-src': { self: true, unsafeInline: true },
			'style-src': { self: true, unsafeInline: true },
			'img-src': { self: true, schemes: ['data:'] },
		})
		expect(csp).toContain("default-src 'self'")
		expect(csp).toContain("script-src 'self' 'unsafe-inline'")
		expect(csp).toContain("style-src 'self' 'unsafe-inline'")
		expect(csp).toContain("img-src 'self' data:")
	})

	it('should handle sandbox directive with no values', () => {
		const csp = buildContentSecurityPolicy({
			sandbox: true,
		})
		expect(csp).toBe('sandbox')
	})

	it('should handle sandbox directive with values', () => {
		const csp = buildContentSecurityPolicy({
			sandbox: ['allow-scripts', 'allow-same-origin'],
		})
		expect(csp).toBe('sandbox allow-scripts allow-same-origin')
	})

	it('should handle upgrade-insecure-requests', () => {
		const csp = buildContentSecurityPolicy({
			'upgrade-insecure-requests': true,
		})
		expect(csp).toBe('upgrade-insecure-requests')
	})

	it('should handle report-uri with single URI', () => {
		const csp = buildContentSecurityPolicy({
			'report-uri': 'https://example.com/csp-reports',
		})
		expect(csp).toBe('report-uri https://example.com/csp-reports')
	})

	it('should handle report-uri with multiple URIs', () => {
		const csp = buildContentSecurityPolicy({
			'report-uri': [
				'https://example.com/csp-reports',
				'https://backup.example.com/csp-reports',
			],
		})
		expect(csp).toBe(
			'report-uri https://example.com/csp-reports https://backup.example.com/csp-reports',
		)
	})

	it('should handle report-to', () => {
		const csp = buildContentSecurityPolicy({
			'report-to': 'csp-endpoint',
		})
		expect(csp).toBe('report-to csp-endpoint')
	})

	it('should handle trusted-types with array', () => {
		const csp = buildContentSecurityPolicy({
			'trusted-types': ['default', 'myPolicy'],
		})
		expect(csp).toBe('trusted-types default myPolicy')
	})

	it('should handle trusted-types with object', () => {
		const csp = buildContentSecurityPolicy({
			'trusted-types': {
				policies: ['default', 'myPolicy'],
				allowDuplicates: true,
			},
		})
		expect(csp).toBe("trusted-types default myPolicy 'allow-duplicates'")
	})

	it('should handle require-trusted-types-for', () => {
		const csp = buildContentSecurityPolicy({
			'require-trusted-types-for': 'script',
		})
		expect(csp).toBe("require-trusted-types-for 'script'")
	})

	it('should handle block-all-mixed-content', () => {
		const csp = buildContentSecurityPolicy({
			'block-all-mixed-content': true,
		})
		expect(csp).toBe('block-all-mixed-content')
	})

	it('should handle frame-ancestors', () => {
		const csp = buildContentSecurityPolicy({
			'frame-ancestors': {
				hosts: ['https://trusted-embedder.com'],
			},
		})
		expect(csp).toBe('frame-ancestors https://trusted-embedder.com')
	})

	it('should handle all advanced script-src features', () => {
		const csp = buildContentSecurityPolicy({
			'script-src': {
				self: true,
				strictDynamic: true,
				nonces: ['abc123'],
				hosts: ['https://cdn.example.com'],
			},
		})
		expect(csp).toBe(
			"script-src 'self' 'strict-dynamic' 'nonce-abc123' https://cdn.example.com",
		)
	})

	it('should build a comprehensive real-world CSP', () => {
		const csp = buildContentSecurityPolicy({
			'default-src': { self: true },
			'script-src': {
				self: true,
				hosts: ['https://cdn.example.com'],
				nonces: ['416d1177-4d12-4e3b'],
			},
			'style-src': { self: true, unsafeInline: true },
			'img-src': { self: true, schemes: ['data:', 'https:'] },
			'font-src': { self: true, schemes: ['data:'] },
			'connect-src': { self: true, hosts: ['https://api.example.com'] },
			'media-src': { self: true },
			'object-src': { none: true },
			'base-uri': { self: true },
			'form-action': { self: true },
			'frame-ancestors': { none: true },
			'upgrade-insecure-requests': true,
			'report-to': 'csp-endpoint',
		})

		expect(csp).toContain("default-src 'self'")
		expect(csp).toContain(
			"script-src 'self' 'nonce-416d1177-4d12-4e3b' https://cdn.example.com",
		)
		expect(csp).toContain("style-src 'self' 'unsafe-inline'")
		expect(csp).toContain("img-src 'self' data: https:")
		expect(csp).toContain("object-src 'none'")
		expect(csp).toContain('upgrade-insecure-requests')
		expect(csp).toContain('report-to csp-endpoint')
	})

	it('should handle wasm-unsafe-eval', () => {
		const csp = buildContentSecurityPolicy({
			'script-src': {
				self: true,
				wasmUnsafeEval: true,
			},
		})
		expect(csp).toBe("script-src 'self' 'wasm-unsafe-eval'")
	})

	it('should handle script-src-elem and script-src-attr', () => {
		const csp = buildContentSecurityPolicy({
			'script-src-elem': { self: true, hosts: ['https://cdn.example.com'] },
			'script-src-attr': { none: true },
		})
		expect(csp).toBe(
			"script-src-elem 'self' https://cdn.example.com; script-src-attr 'none'",
		)
	})

	it('should handle style-src-elem and style-src-attr', () => {
		const csp = buildContentSecurityPolicy({
			'style-src-elem': { self: true },
			'style-src-attr': { unsafeInline: true },
		})
		expect(csp).toBe("style-src-elem 'self'; style-src-attr 'unsafe-inline'")
	})

	it('should handle worker-src', () => {
		const csp = buildContentSecurityPolicy({
			'worker-src': { self: true, hosts: ['https://workers.example.com'] },
		})
		expect(csp).toBe("worker-src 'self' https://workers.example.com")
	})

	it('should handle manifest-src', () => {
		const csp = buildContentSecurityPolicy({
			'manifest-src': { self: true },
		})
		expect(csp).toBe("manifest-src 'self'")
	})

	it('should handle child-src', () => {
		const csp = buildContentSecurityPolicy({
			'child-src': { self: true },
		})
		expect(csp).toBe("child-src 'self'")
	})

	it('should handle unsafe-hashes', () => {
		const csp = buildContentSecurityPolicy({
			'script-src': {
				unsafeHashes: true,
				hashes: ['sha256-abc123'],
			},
		})
		expect(csp).toBe("script-src 'unsafe-hashes' 'sha256-abc123'")
	})

	it('should handle report-sample', () => {
		const csp = buildContentSecurityPolicy({
			'script-src': {
				self: true,
				reportSample: true,
			},
		})
		expect(csp).toBe("script-src 'self' 'report-sample'")
	})

	it('should handle inline-speculation-rules', () => {
		const csp = buildContentSecurityPolicy({
			'script-src': {
				self: true,
				inlineSpeculationRules: true,
			},
		})
		expect(csp).toBe("script-src 'self' 'inline-speculation-rules'")
	})

	it('should handle fenced-frame-src (experimental)', () => {
		const csp = buildContentSecurityPolicy({
			'fenced-frame-src': { self: true },
		})
		expect(csp).toBe("fenced-frame-src 'self'")
	})
})
