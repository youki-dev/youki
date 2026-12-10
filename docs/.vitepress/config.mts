import { defineConfig, type DefaultTheme } from 'vitepress'

// Same rule as mdBook's heading ids, so links to the old site keep their anchors.
const slugify = (s: string): string =>
  s
    .trim()
    .replace(/\s/g, '-')
    .replace(/[^\p{L}\p{N}_-]/gu, '')
    .replace(/[A-Z]/g, (c) => c.toLowerCase())

// One sidebar per header entry. Each page is listed in exactly one sidebar,
// and a page shows the sidebar that lists it, whatever its directory.
const sidebars: Record<string, DefaultTheme.SidebarItem[]> = {
  User: [
    { text: 'Getting Started', link: '/user/introduction', items: [
      { text: 'Basic Setup', link: '/user/basic_setup' },
      { text: 'Basic Usage', link: '/user/basic_usage' },
    ] },
    { text: 'Integrations', items: [
      { text: 'Webassembly', link: '/user/webassembly' },
      { text: 'Kubernetes', link: '/user/kubernetes' },
    ] },
    { text: 'Crates', link: '/user/crates', items: [
      { text: 'libcgroups', link: '/user/libcgroups' },
      { text: 'libcontainer', link: '/user/libcontainer' },
      { text: 'liboci-cli', link: '/user/liboci_cli' },
      { text: 'libseccomp', link: '/user/libseccomp' },
    ] },
    { text: 'Community', link: '/community/introduction', items: [
      { text: 'Adopters and Use Cases', link: '/community/adopters_and_use_cases' },
      { text: 'Maintainer', link: '/community/maintainer' },
      { text: 'Governance', link: '/community/governance' },
      { text: 'Chat', link: '/community/chat' },
    ] },
  ],
  Developer: [
    { text: 'Getting Started', link: '/developer/introduction', items: [
      { text: 'Basics', link: '/developer/basics' },
      { text: 'Good places to start', link: '/developer/good_places_to_start' },
      { text: 'Repository Structure', link: '/developer/repo_structure' },
      { text: 'Debugging', link: '/developer/debugging' },
    ] },
    { text: 'Contributing', link: '/community/contributing', items: [
      { text: 'Unwritten Rules', link: '/developer/unwritten_rules' },
      { text: 'This Documentation', link: '/developer/documentation_mdbook' },
      { text: 'Release', link: '/community/release' },
    ] },
    { text: 'Crates', link: '/developer/crate_specific_information', items: [
      { text: 'libcgroups', link: '/developer/libcgroups' },
      { text: 'libcontainer', link: '/developer/libcontainer' },
      { text: 'liboci-cli', link: '/developer/liboci_cli' },
      { text: 'libseccomp', link: '/developer/libseccomp' },
      { text: 'youki', link: '/developer/youki' },
    ] },
    { text: 'Testing', link: '/developer/e2e/e2e_tests', items: [
      { text: 'Contest', link: '/developer/e2e/rust_oci_test', items: [
        { text: 'integration_test', link: '/developer/e2e/integration_test' },
        { text: 'test_framework', link: '/developer/e2e/test_framework' },
        { text: 'runtimetest', link: '/developer/e2e/runtimetest' },
      ] },
      { text: 'containerd integration test', link: '/developer/e2e/containerd_integration_test_using_youki' },
      { text: 'runtime tools', link: '/developer/e2e/runtime_tools' },
      { text: 'runc compatibility test', link: '/developer/e2e/runc_compatibility_test' },
      { text: 'Kubernetes test', link: '/developer/e2e/kubernetes_test' },
    ] },
  ],
}

const links = (items: DefaultTheme.SidebarItem[]): string[] =>
  items.flatMap((i) => [...(i.link ? [i.link] : []), ...links(i.items ?? [])])

const base = '/youki/'

export default defineConfig({
  title: 'Youki User and Developer Documentation',
  base,
  // VitePress does not add base to head links.
  head: [['link', { rel: 'icon', href: `${base}favicon.ico` }]],
  srcDir: 'src',
  markdown: {
    anchor: { slugify },
    // mdBook renders "it's" with a curly quote and leaves ":)" alone; do the same.
    typographer: true,
    emoji: { shortcuts: {} },
  },
  themeConfig: {
    siteTitle: 'youki',
    // The site title next to it says youki, so the image needs no alt text.
    logo: { light: '/youki-mark.png', dark: '/youki-mark-dark.png', alt: '' },
    search: { provider: 'local' },
    nav: Object.entries(sidebars).map(([text, items]) => ({
      text,
      link: links(items)[0],
      activeMatch: `^(${links(items).join('|')})$`,
    })),
    sidebar: Object.fromEntries(
      Object.values(sidebars).flatMap((items) => links(items).map((link) => [link, items])),
    ),
    socialLinks: [{ icon: 'github', link: 'https://github.com/youki-dev/youki' }],
  },
})
