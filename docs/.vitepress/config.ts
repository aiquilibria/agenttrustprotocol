import { defineConfig } from 'vitepress'

// The current version: what the main pages show.
const specVersions = {
  text: 'ATP Specification',
  items: [
    { text: 'v0.3 (current)', link: '/spec/v0.3' },
    { text: 'Ontology v0.3.0', link: '/ontology/v0.3.0' },
    { text: 'Migrating from v0.2 to v0.3', link: '/migrating-v0.2-to-v0.3' },
    { text: 'Archive', link: '/archive' },
  ],
}

// Earlier versions. Their addresses never change: committed records and
// citations name them.
const archive = {
  text: 'Archive',
  items: [
    { text: 'About the archive', link: '/archive' },
    { text: 'Specification v0.2.1', link: '/spec/v0.2' },
    { text: 'Specification v0.1', link: '/spec/v0.1' },
    { text: 'Ontology v0.2.1', link: '/ontology/v0.2.1' },
    { text: 'Ontology v0.2.0', link: '/ontology/v0.2.0' },
    { text: 'Current version: v0.3', link: '/spec/v0.3' },
  ],
}

export default defineConfig({
  title: 'Agent Trust Protocol',
  description: 'An open protocol for verifiable AI agent task execution.',
  base: '/',
  srcExclude: ['internal/**'],

  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' }],
    ['meta', { property: 'og:title', content: 'Agent Trust Protocol' }],
    ['meta', { property: 'og:description', content: 'An open protocol for verifiable AI agent task execution.' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:url', content: 'https://agenttrustprotocol.org' }],
    ['meta', { name: 'twitter:card', content: 'summary_large_image' }],
  ],

  themeConfig: {
    nav: [
      { text: 'Home', link: '/' },
      {
        text: 'Specification',
        items: [
          { text: 'v0.3 (current)', link: '/spec/v0.3' },
          { text: 'Ontology v0.3.0', link: '/ontology/v0.3.0' },
          { text: 'Migrating from v0.2 to v0.3', link: '/migrating-v0.2-to-v0.3' },
        ],
      },
      { text: 'Archive', link: '/archive' },
      { text: 'Changelog', link: '/changelog' },
      { text: 'Contributing', link: '/contributing' },
      { text: 'FAQ', link: '/faq' },
    ],

    sidebar: {
      // The current version's pages show only the current version; the archived
      // pages show the archive.
      '/ontology/v0.3.0': [specVersions],
      '/migrating-v0.2-to-v0.3': [specVersions],
      '/ontology/v0.2': [archive],
      '/archive': [archive],
      '/spec/v0.1': [archive],
      '/spec/v0.3': [
        specVersions,
        {
          text: 'On this page',
          items: [
            { text: 'Abstract', link: '/spec/v0.3#abstract' },
            { text: '1. Introduction', link: '/spec/v0.3#_1-introduction' },
            { text: '2. Terminology', link: '/spec/v0.3#_2-terminology' },
            { text: '3. Architecture', link: '/spec/v0.3#_3-architecture-overview' },
            { text: '4. System Types', link: '/spec/v0.3#_4-atp-compliant-system-types' },
            { text: '5. Proof Structure', link: '/spec/v0.3#_5-proof-structure' },
            { text: '6. Task Classification', link: '/spec/v0.3#_6-task-classification-ontology' },
            { text: '7. Communication', link: '/spec/v0.3#_7-communication-protocols' },
            { text: '8. Core Patterns', link: '/spec/v0.3#_8-core-patterns' },
            { text: '9. Verification', link: '/spec/v0.3#_9-verification-assessment' },
            { text: '10. Authorization', link: '/spec/v0.3#_10-authorization' },
            { text: '11. ATP Exchange', link: '/spec/v0.3#_11-atp-exchange' },
            { text: '12. API Specifications', link: '/spec/v0.3#_12-api-specifications' },
            { text: '13. Security', link: '/spec/v0.3#_13-security-considerations' },
            { text: '14. Implementation', link: '/spec/v0.3#_14-implementation-requirements' },
            { text: '15. Extensions', link: '/spec/v0.3#_15-extensions-optional' },
            { text: '16. Roadmap', link: '/spec/v0.3#_16-roadmap' },
            { text: '17. Changes from v0.2.1', link: '/spec/v0.3#_17-changes-from-v0-2-1' },
            { text: 'Appendix A. Delegation Chain', link: '/spec/v0.3#appendix-a-example-delegation-chain' },
          ],
        },
      ],
      '/spec/v0.2': [
        archive,
        {
          text: 'On this page',
          items: [
            { text: 'Abstract', link: '/spec/v0.2#abstract' },
            { text: '1. Introduction', link: '/spec/v0.2#_1-introduction' },
            { text: '2. Terminology', link: '/spec/v0.2#_2-terminology' },
            { text: '3. Architecture', link: '/spec/v0.2#_3-architecture-overview' },
            { text: '4. System Types', link: '/spec/v0.2#_4-atp-compliant-system-types' },
            { text: '5. Proof Structure', link: '/spec/v0.2#_5-proof-structure' },
            { text: '6. Task Classification', link: '/spec/v0.2#_6-task-classification-ontology' },
            { text: '7. Communication', link: '/spec/v0.2#_7-communication-protocols' },
            { text: '8. Core Patterns', link: '/spec/v0.2#_8-core-patterns' },
            { text: '9. Verification', link: '/spec/v0.2#_9-verification-assessment' },
            { text: '10. Authorization', link: '/spec/v0.2#_10-authorization' },
            { text: '11. ATP Exchange', link: '/spec/v0.2#_11-atp-exchange' },
            { text: '12. API Specifications', link: '/spec/v0.2#_12-api-specifications' },
            { text: '13. Security', link: '/spec/v0.2#_13-security-considerations' },
            { text: '14. Implementation', link: '/spec/v0.2#_14-implementation-requirements' },
          ],
        },
      ],
      // The unversioned landing pages. Last: a key matches by prefix, first match wins.
      '/ontology/': [specVersions],
      '/spec/': [specVersions],
    },

    socialLinks: [
      { icon: 'github', link: 'https://github.com/aiquilibria/agenttrustprotocol' },
    ],

    search: {
      provider: 'local',
    },

    footer: {
      message: 'Released under the <a href="https://www.apache.org/licenses/LICENSE-2.0">Apache 2.0 License</a>.',
      copyright: 'Copyright © 2026 AIquilibria',
    },

    banner: {
      dismissable: false,
      text: 'ATP is published for community review and is not the work of a standards body. The current version is v0.3.',
    },
  },
})
