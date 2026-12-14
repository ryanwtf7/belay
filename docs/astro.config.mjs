import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://ryanwtf7.github.io',
  base: '/belay',
  integrations: [
    starlight({
      title: 'Belay',
      description: 'MCP control plane for a VPS: durable agent sessions, jobs, and approval-gated root access.',
      logo: {
        src: './src/assets/logo.svg',
        alt: 'Belay',
      },
      favicon: '/favicon.svg',
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/ryanwtf7/belay',
        },
      ],
      editLink: {
        baseUrl: 'https://github.com/ryanwtf7/belay/edit/master/docs/',
      },
      lastUpdated: true,
      pagination: true,
      tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 3 },
      customCss: ['./src/styles/custom.css'],
      head: [
        {
          tag: 'meta',
          attrs: { name: 'theme-color', content: '#0b1017' },
        },
      ],
      sidebar: [
        {
          label: 'Start',
          items: [
            { label: 'Quickstart', slug: 'getting-started/quickstart' },
            { label: 'Install', slug: 'getting-started/installation' },
            { label: 'Connect Claude', slug: 'getting-started/connector' },
          ],
        },
        {
          label: 'Guides',
          items: [
            { label: 'Agent sessions', slug: 'guides/sessions' },
            { label: 'Background jobs', slug: 'guides/jobs' },
            { label: 'Files and projects', slug: 'guides/files-and-projects' },
            { label: 'Git', slug: 'guides/git' },
            { label: 'System and Docker', slug: 'guides/system' },
            { label: 'Root approvals', slug: 'guides/approvals' },
          ],
        },
        {
          label: 'Reference',
          items: [
            { label: 'API reference', slug: 'reference/tools' },
            { label: 'Configuration', slug: 'reference/configuration' },
            { label: 'Authentication', slug: 'reference/authentication' },
          ],
        },
        {
          label: 'Operations',
          items: [
            { label: 'Runbook', slug: 'operations/runbook' },
            { label: 'Releases', slug: 'operations/releases' },
          ],
        },
        {
          label: 'Security',
          items: [
            { label: 'Threat model', slug: 'security/threat-model' },
            { label: 'Policy and reporting', slug: 'security/policy' },
          ],
        },
        {
          label: 'Project',
          items: [
            { label: 'Architecture', slug: 'project/architecture' },
            { label: 'Milestones', slug: 'project/status' },
            { label: 'Contributing', slug: 'project/contributing' },
          ],
        },
      ],
    }),
  ],
});
