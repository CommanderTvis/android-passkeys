// Renders README.md as the project page at https://commandertvis.github.io/android-passkeys/, in the style of the
// user site (commandertvis.github.io), whose fonts it loads from the same origin. Usage: bun scripts/readme-page.ts <out-dir>
import { cp, mkdir } from "node:fs/promises";
import { join } from "node:path";

const out = process.argv[2];
if (!out) throw new Error("usage: bun scripts/readme-page.ts <out-dir>");
const root = join(import.meta.dir, "..");
const markdown = await Bun.file(join(root, "README.md")).text();
const body = Bun.markdown.html(markdown);
const title = "android-passkeys";
const description = "Local, device-bound Android passkeys in two kinds: classic and post-quantum (ML-DSA).";
const fonts = "/assets/fonts/ibm-plex-sans/IBMPlexSans";

const page = `<!doctype html>
<html lang="en">
    <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <meta name="description" content="${description}" />
        <meta property="og:title" content="${title}" />
        <meta property="og:description" content="${description}" />
        <meta property="og:url" content="https://commandertvis.github.io/android-passkeys/" />
        <link rel="canonical" href="https://commandertvis.github.io/android-passkeys/" />
        <title>${title}</title>
        <link rel="preload" href="${fonts}-Regular.woff2" as="font" type="font/woff2" crossorigin />
        <link rel="preload" href="${fonts}-Bold.woff2" as="font" type="font/woff2" crossorigin />
        <style>
            @font-face { font-family: "IBM Plex Sans"; src: url("${fonts}-Regular.woff2") format("woff2"); font-weight: 400; font-style: normal; font-display: block; }
            @font-face { font-family: "IBM Plex Sans"; src: url("${fonts}-Bold.woff2") format("woff2"); font-weight: 700; font-style: normal; font-display: block; }
            @font-face { font-family: "IBM Plex Sans"; src: url("${fonts}-Italic.woff2") format("woff2"); font-weight: 400; font-style: italic; font-display: block; }
            body { font-family: "IBM Plex Sans", "Helvetica Neue", Arial, sans-serif; font-size: 1rem; line-height: 1.6; max-width: 720px; margin: 40px auto; padding: 0 20px; color: #222; background: #fff; overflow-wrap: anywhere; }
            h1 { font-size: 1.625rem; margin-bottom: 4px; }
            h2 { font-size: 1.25rem; margin-top: 32px; margin-bottom: 8px; }
            h3 { font-size: 1rem; margin: 16px 0 0; }
            hr { border: none; border-top: 1px solid #ccc; margin: 24px 0; }
            a { color: #1a0dab; }
            a:visited { color: #609; }
            a:focus-visible { outline: 3px solid currentColor; outline-offset: 3px; }
            ul { padding-left: 20px; }
            li { margin-bottom: 6px; }
            code { font-size: 0.875rem; }
            pre { background: #f6f6f6; padding: 12px 16px; overflow-x: auto; }
            table { border-collapse: collapse; }
            td { padding: 4px 8px 4px 0; vertical-align: top; color: #555; font-size: 0.9375rem; }
            img { max-width: 100%; height: auto; }
            footer p { font-size: 0.8125rem; color: #555; }
            @media (max-width: 480px) { body { margin-block: 24px; padding-inline: 16px; } }
        </style>
    </head>
    <body>
        <main>
${body}
        </main>
        <hr />
        <footer>
            <p>Source: <a href="https://github.com/CommanderTvis/android-passkeys">GitHub</a>, mirrored on <a href="https://git.iaroslav.casa/commandertvis/android-passkeys">git.iaroslav.casa</a>. Generated from README.md.</p>
        </footer>
    </body>
</html>
`;

await mkdir(out, { recursive: true });
await Bun.write(join(out, "index.html"), page);
await cp(join(root, "docs"), join(out, "docs"), { recursive: true });
