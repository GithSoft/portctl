// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	site: 'https://portctl.pages.dev',
	integrations: [
		starlight({
			title: 'portctl',
			description: 'Assign and reuse local development ports across projects.',
			social: [
				{ icon: 'github', label: 'GitHub', href: 'https://github.com/GithSoft/portctl' }
			],
			customCss: [
				'./src/styles/custom.css'
			],
			editLink: {
				baseUrl: 'https://github.com/GithSoft/portctl/edit/main/website/'
			},
			sidebar: [
				{
					label: 'Getting Started',
					items: [
						{ label: 'Quickstart', slug: 'getting-started/quickstart' },
						{ label: 'Installation', slug: 'getting-started/installation' },
					],
				},
				{
					label: 'Core Guides',
					items: [
						{ label: 'Cloudflare Tunnel', slug: 'guides/cloudflare-tunnel' },
						{ label: 'Inspect and stop listeners', slug: 'guides/process-hunter' },
						{ label: 'Scripting and agents', slug: 'guides/ai-agent-mcp' },
					],
				},
				{
					label: 'Reference',
					items: [
						{ label: 'CLI reference', slug: 'reference/cli-commands' },
						{ label: 'Registry and project names', slug: 'reference/architecture' },
						{ label: 'Roadmap', slug: 'reference/roadmap' },
					],
				},
			],
		}),
	],
});
