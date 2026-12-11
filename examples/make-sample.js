#!/usr/bin/env node
// Builds a small DRM-free EPUB to try Fuse with: node examples/make-sample.js sample.epub
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { writeZip } from '../lib/zipwrite.js';

const chapters = [
  ['The Package', [
    'The envelope was waiting under the third bench from the fountain, exactly where the note said it would be. Mara sat down, opened a newspaper she had no intention of reading, and let a full minute pass before she slid it into her coat.',
    'Inside was a single photograph, a street map with one corner torn away, and a card printed in plain grey type. The card did not say who had sent it. It only said what would happen if she said no.',
  ]],
  ['The Courier', [
    'The courier wore a yellow raincoat on a day without rain, which Mara decided was either a signal or a very poor disguise. He walked past her twice before he stopped to ask for the time.',
    '"Ten past four," she said. He nodded as if she had answered a much harder question, and left a key on the arm of the bench.',
  ]],
  ['The Last Page', [
    'By the time she reached the station the map made sense. The torn corner was not missing; it was the destination, and she had been carrying it all along.',
    'She read the card one last time, then held it over the candle on the cafe table and watched the grey letters curl and blacken until there was nothing left to read.',
  ]],
];

const xhtml = (title, body) => `<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">
<head><title>${title}</title><link rel="stylesheet" href="../css/book.css"/></head>
<body>${body}</body>
</html>
`;

export function makeSampleEpub() {
  const files = [
    { name: 'mimetype', data: 'application/epub+zip', store: true },
    { name: 'META-INF/container.xml', data: `<?xml version="1.0"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>
</container>` },
    { name: 'OEBPS/css/book.css', data: `h1 { font-variant: small-caps; letter-spacing: 0.04em; }
.seal { display: block; width: 6rem; height: 6rem; margin: 2rem auto; background: url(../images/seal.svg) center / contain no-repeat; }
p + p { text-indent: 1.5em; margin-top: 0; }` },
    { name: 'OEBPS/images/seal.svg', data: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><circle cx="50" cy="50" r="44" fill="none" stroke="#7a2e1d" stroke-width="6"/><path d="M30 52 L45 66 L72 36" fill="none" stroke="#7a2e1d" stroke-width="8" stroke-linecap="round"/></svg>` },
  ];
  const manifest = [];
  const spine = [];
  const navItems = [];
  chapters.forEach(([title, paras], i) => {
    const name = `ch${i + 1}.xhtml`;
    const next = i + 1 < chapters.length ? `<p><a href="ch${i + 2}.xhtml">Continue to ${chapters[i + 1][0]}</a></p>` : '';
    const art = i === 0 ? '<img src="../images/seal.svg" alt="A wax seal" width="96"/>' : '<span class="seal"></span>';
    // The script is here on purpose: the reader must strip it.
    const body = `<h1 id="top">${title}</h1>${art}${paras.map((p) => `<p>${p}</p>`).join('')}${next}<script>document.title='pwned'</script>`;
    files.push({ name: `OEBPS/text/${name}`, data: xhtml(title, body) });
    manifest.push(`<item id="c${i + 1}" href="text/${name}" media-type="application/xhtml+xml"/>`);
    spine.push(`<itemref idref="c${i + 1}"/>`);
    navItems.push(`<li><a href="text/${name}">${title}</a></li>`);
  });
  files.push({ name: 'OEBPS/nav.xhtml', data: `<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><head><title>Contents</title></head>
<body><nav epub:type="toc"><ol>${navItems.join('')}</ol></nav></body></html>` });
  files.push({ name: 'OEBPS/content.opf', data: `<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:identifier id="uid">urn:uuid:7c1f6a52-2b1d-4a43-9d0e-5d6f0a1e2b3c</dc:identifier>
    <dc:title>This Message Will Burn &amp; Other Errands</dc:title>
    <dc:language>en</dc:language>
    <meta property="dcterms:modified">2026-12-11T00:00:00Z</meta>
  </metadata>
  <manifest>
    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
    <item id="css" href="css/book.css" media-type="text/css"/>
    <item id="seal" href="images/seal.svg" media-type="image/svg+xml"/>
    ${manifest.join('\n    ')}
  </manifest>
  <spine>${spine.join('')}</spine>
</package>` });
  return writeZip(files);
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  const out = process.argv[2] || 'sample.epub';
  fs.writeFileSync(out, makeSampleEpub());
  console.log(`Wrote ${out}`);
}
