# Third-party notices

SSH Gateway's original source and documentation are licensed under [MIT](LICENSE).
Third-party software retains its own copyright and license terms.

## Browser and server runtime

| Component | License / source |
| --- | --- |
| @xterm/xterm | MIT — https://github.com/xtermjs/xterm.js |
| @xterm/addon-fit | MIT — https://github.com/xtermjs/xterm.js |
| qrcode-generator | MIT — Copyright (c) 2009 Kazuhiko Arase — https://github.com/kazuhikoarase/qrcode-generator |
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

## qrcode-generator

Copyright (c) 2009 Kazuhiko Arase

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
