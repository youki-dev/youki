# This Documentation

This documentation is created using VitePress and aims to provide a concise reference for users and developers of youki. For more information on VitePress itself, you can check out the [VitePress documentation](https://vitepress.dev/).

Please make sure that you update this documentation along with newly added features and resources that you found helpful while developing, so that it will be helpful for newcomers.

Currently this documentation is hosted at [https://youki-dev.github.io/youki/](https://youki-dev.github.io/youki/), using GitHub pages. GitHub CI actions are used to automatically check if any files are changed in /docs on each PR and each push / PR merge to main branch, and if there are any changes, the documentation is built. On main it is also deployed to gh-pages with the [https://github.com/peaceiris/actions-gh-pages](https://github.com/peaceiris/actions-gh-pages) GitHub action. The build fails on a dead internal link.

The pages are the Markdown files in docs/src. The header and the sidebars are defined in docs/.vitepress/config.mts, so add a new page to the sidebar there.

When testing locally you can manually test the changes by running `npm ci` and then `npm run dev` in the docs directory (after installing Node.js), which will temporarily serve the documentation at `localhost:5173/youki/` by default. You can check the VitePress documentation for more information.  
(If you are running inside a Dev Container, use `npm run dev -- --host 0.0.0.0` instead)

If you want to test it using gh-pages on your own fork, you can use following steps in the docs directory.

```console
git worktree prune
# Do this if you are running this command first time after booting,
# As after shutdown /tmp files are removed
git branch -D gh-pages && git worktree add /tmp/book -b gh-pages
npm run build
rm -rf /tmp/book/* # this won't delete the .git directory
cp -rp .vitepress/dist/* /tmp/book/
cd /tmp/book
git add -A
git commit 'new book message'
git push -f origin gh-pages
cd -
```
