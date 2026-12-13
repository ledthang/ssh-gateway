# Third-party notices

SSH Gateway's original source and documentation are licensed under [MIT](LICENSE).
Third-party software retains its own copyright and license terms.

## Browser and server runtime

| Component | License / source |
| --- | --- |
| @xterm/xterm | MIT — https://github.com/xtermjs/xterm.js |
| @xterm/addon-fit | MIT — https://github.com/xtermjs/xterm.js |
| ssh2 | MIT — https://github.com/mscdex/ssh2 |
| ws | MIT — https://github.com/websockets/ws |

The exact dependency versions and transitive dependencies are listed in
[package-lock.json](package-lock.json). The image keeps the installed production
packages and their upstream license/copyright files under /app/node_modules.
Do not remove those files during redistribution. The Web listener exposes the
shipped browser dependency license texts at /licenses/xterm.txt and
/licenses/addon-fit.txt and the project license at /licenses/project.txt.
The Node.js/Alpine base image and OpenSSH packages carry their own license
terms; consult the upstream image and package license information when
redistributing the entire image. This index is not a substitute for those texts.

## Vendored development skills

- [minimalist-ui](.agents/skills/minimalist-ui/SOURCE.md): upstream MIT text in
  [LICENSE](.agents/skills/minimalist-ui/LICENSE).
- [avoid-ai-design](.agents/skills/avoid-ai-design/SOURCE.md): upstream MIT text in
  [LICENSE](.agents/skills/avoid-ai-design/LICENSE).

These are repository-local development tools, not runtime image contents.
Preserve their original notices and source references.
