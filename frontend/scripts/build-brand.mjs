// Builds every brand asset from one radar mark: SVG logos, favicons, application icons, Open Graph image,
// the login background and the base layer of the dashboard map. Run: npm run brand
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { geoContains, geoEquirectangular } from "d3-geo";
import sharp from "sharp";
import { feature } from "topojson-client";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const pub = (p) => resolve(root, "public", p);
const word = JSON.parse(readFileSync(resolve(root, "../brand/wordmark.json"), "utf8"));
const places = JSON.parse(readFileSync(resolve(root, "../brand/places.json"), "utf8"));
const land110 = JSON.parse(readFileSync(resolve(root, "node_modules/world-atlas/land-110m.json"), "utf8"));
const land = feature(land110, land110.objects.land);

// ------------------------------------------------------------------ mark (coordinates traced from the reference)
const defs = (id) => `
<linearGradient id="${id}a" x1="170" y1="175" x2="690" y2="520" gradientUnits="userSpaceOnUse"><stop stop-color="#0be6ff"/><stop offset=".72" stop-color="#05d4fb"/><stop offset="1" stop-color="#0a8be6"/></linearGradient>
<linearGradient id="${id}b" x1="180" y1="540" x2="583" y2="838" gradientUnits="userSpaceOnUse"><stop stop-color="#08dcff"/><stop offset="1" stop-color="#069fe8"/></linearGradient>
<linearGradient id="${id}r" x1="640" y1="540" x2="720" y2="828" gradientUnits="userSpaceOnUse"><stop stop-color="#dfe3ea"/><stop offset="1" stop-color="#a5b0ca"/></linearGradient>
<linearGradient id="${id}d" x1="640" y1="230" x2="800" y2="520" gradientUnits="userSpaceOnUse"><stop stop-color="#0a4566"/><stop offset="1" stop-color="#062339" stop-opacity=".35"/></linearGradient>
<linearGradient id="${id}t" x1="330" y1="320" x2="620" y2="700" gradientUnits="userSpaceOnUse"><stop stop-color="#13ddf8"/><stop offset=".6" stop-color="#0d86b8"/><stop offset="1" stop-color="#0b4f74" stop-opacity=".5"/></linearGradient>
<radialGradient id="${id}g" cx="562" cy="520" r="300" gradientUnits="userSpaceOnUse"><stop stop-color="#1af6ff" stop-opacity=".95"/><stop offset=".45" stop-color="#0fb6d6" stop-opacity=".55"/><stop offset="1" stop-color="#0a6f93" stop-opacity=".08"/></radialGradient>
<linearGradient id="${id}s" x1="562" y1="520" x2="1040" y2="285" gradientUnits="userSpaceOnUse"><stop stop-color="#16f3ff"/><stop offset=".55" stop-color="#1ce9f8"/><stop offset="1" stop-color="#0c9fc4" stop-opacity=".55"/></linearGradient>`;

const ring = (id) => `
<path d="M688 222A333 333 0 0 1 815 515L735 515A255 255 0 0 0 622 272Z" fill="url(#${id}d)"/>
<path d="M512 703A195 195 0 1 1 705 495" fill="none" stroke="url(#${id}t)" stroke-width="15"/>
<path d="M512 624A111 111 0 1 1 622 466" fill="none" stroke="url(#${id}t)" stroke-width="9"/>
<path d="M163 515A333 333 0 0 1 688 222L622 272A252 252 0 0 0 265 430Z" fill="url(#${id}a)"/>
<path d="M178 600L250 532A252 252 0 0 0 527 758L583 828A333 333 0 0 1 178 600Z" fill="url(#${id}b)"/>
<path d="M543 630H662C704 626 727 588 725 540L805 583C804 640 768 690 702 690L828 828H722Z" fill="url(#${id}r)"/>`;

/** Login and sidebar variant: the sweep is a blade that leaves the ring. */
const blade = (id) => `${ring(id)}
<path d="M562 520L625 330L765 350L823 456Z" fill="url(#${id}g)" opacity=".55"/>
<path d="M562 519C640 505 722 490 790 452C860 410 952 350 1046 280C950 382 850 470 743 537Z" fill="url(#${id}s)"/>`;
/** Favicon variant: the sweep is a needle with two round ends. */
const needle = (id) => `${ring(id)}
<path d="M562 520L625 326L842 337Z" fill="url(#${id}g)" opacity=".7"/>
<path d="M551 503L838 330L846 344L574 538Z" fill="#0ef4ff"/><circle cx="562" cy="520" r="24" fill="#0ef4ff"/><circle cx="842" cy="337" r="24" fill="#12dcf4"/>`;

const svg = (box, body, extra = "") => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${box}" ${extra}>${body}</svg>`;
const tile = (radius) => `<rect width="1020" height="1020" rx="${radius}" fill="#020c18"/><rect x="8" y="8" width="1004" height="1004" rx="${Math.max(radius - 8, 0)}" fill="none" stroke="#0aa5d8" stroke-width="12" opacity=".75"/>`;
const wordDefs = (dark) => `<linearGradient id="w1" x1="0" y1="0" x2="0" y2="1"><stop stop-color="${dark ? "#ffffff" : "#22344a"}"/><stop offset="1" stop-color="${dark ? "#a9b4cb" : "#0b1a2c"}"/></linearGradient><linearGradient id="w2" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#0be0ff"/><stop offset="1" stop-color="#0a9bf0"/></linearGradient>`;
const words = `<path d="${word.words[0].path}" fill="url(#w1)"/><path d="${word.words[1].path}" fill="url(#w2)"/>`;

const mark = svg("140 150 930 710", `<defs>${defs("m")}</defs>${blade("m")}`);
const favicon = svg("0 0 1020 1020", `<defs>${defs("f")}</defs>${tile(200)}<g transform="translate(-4 4)">${needle("f")}</g>`);
const appIcon = svg("0 0 1020 1020", `<defs>${defs("f")}</defs><rect width="1020" height="1020" fill="#020c18"/><g transform="translate(76 80) scale(.85)">${needle("f")}</g>`);
const wordmark = svg(`0 0 ${word.width} ${word.height}`, `<defs>${wordDefs(true)}</defs>${words}`);
const lockup = (dark) => {
  const s = 940 / word.width;
  return svg("0 0 1000 560", `<defs>${defs("k")}${wordDefs(dark)}</defs><g transform="translate(302 -72) scale(.44)">${blade("k")}</g><g transform="translate(30 356) scale(${s})">${words}</g>`);
};

// ------------------------------------------------------------------ ICO container with PNG images
function ico(images) {
  const head = Buffer.alloc(6 + 16 * images.length);
  head.writeUInt16LE(1, 2);
  head.writeUInt16LE(images.length, 4);
  let offset = head.length;
  images.forEach(({ size, data }, i) => {
    const o = 6 + 16 * i;
    head.writeUInt8(size % 256, o);
    head.writeUInt8(size % 256, o + 1);
    head.writeUInt16LE(1, o + 4);
    head.writeUInt16LE(32, o + 6);
    head.writeUInt32LE(data.length, o + 8);
    head.writeUInt32LE(offset, o + 12);
    offset += data.length;
  });
  return Buffer.concat([head, ...images.map((i) => i.data)]);
}
const png = (source, w, h) => sharp(Buffer.from(source), { density: 200 }).resize(w, h, { fit: "contain", background: "#0000" }).png({ compressionLevel: 9 }).toBuffer();

// ------------------------------------------------------------------ login background, 1672 x 941 like the reference
function loginBackground() {
  const W = 1672, H = 941, out = [];
  // The map is centred on Asia: Africa and Europe on the left, the Americas on the right.
  const proj = geoEquirectangular().rotate([-150, 0]).scale(268).translate([790, 474]);
  const dots = [];
  for (let y = 112; y < 700; y += 10.4)
    for (let x = 2; x < W; x += 11.4) {
      const p = proj.invert([x, y]);
      if (p && Math.abs(p[1]) < 84 && geoContains(land, p)) dots.push(`<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.7"/>`);
    }
  // Earth: a very large circle whose top edge is the horizon.
  const R = 1720, cx = 836, cy = 650 + R;
  const lights = [], arcs = [];
  let seed = 7;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const hubs = [[222, 845, 9], [462, 727, 6], [1285, 845, 8], [1452, 817, 7], [1198, 716, 5], [94, 903, 4], [1395, 915, 5], [640, 800, 4], [1040, 790, 4]];
  for (const [hx, hy, r] of hubs) {
    lights.push(`<circle cx="${hx}" cy="${hy}" r="${r * 3}" fill="url(#hub)"/><ellipse cx="${hx}" cy="${hy}" rx="${r}" ry="${r * 0.55}" fill="#8df6ff"/>`);
    for (let i = 0; i < 95; i++) {
      const a = rnd() * 6.283, d = rnd() ** 0.6 * 250, x = hx + Math.cos(a) * d, y = hy + Math.sin(a) * d * 0.3 + (Math.cos(a) * d * (hx < 836 ? -0.28 : 0.28));
      if (Math.hypot(x - cx, y - cy) < R - 14) lights.push(`<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${(0.5 + rnd() * 1.1).toFixed(2)}" fill="#7fe3ff" opacity="${(0.25 + rnd() * 0.6).toFixed(2)}"/>`);
    }
  }
  for (const [i, a] of hubs.entries()) for (const b of hubs.slice(i + 1)) if (Math.hypot(a[0] - b[0], a[1] - b[1]) < 480)
    arcs.push(`<path d="M${a[0]} ${a[1]}Q${(a[0] + b[0]) / 2} ${Math.min(a[1], b[1]) - 26} ${b[0]} ${b[1]}"/>`);
  out.push(`<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><defs>
<radialGradient id="sky" cx="836" cy="690" r="980" gradientUnits="userSpaceOnUse"><stop stop-color="#063a66"/><stop offset=".45" stop-color="#03182c"/><stop offset="1" stop-color="#010812"/></radialGradient>
<radialGradient id="glow" cx="${cx}" cy="${cy}" r="${R + 190}" gradientUnits="userSpaceOnUse"><stop offset="${(R / (R + 190)).toFixed(4)}" stop-color="#18a9ff" stop-opacity=".85"/><stop offset="${((R + 26) / (R + 190)).toFixed(4)}" stop-color="#0b78d8" stop-opacity=".42"/><stop offset="${((R + 80) / (R + 190)).toFixed(4)}" stop-color="#0759a8" stop-opacity=".16"/><stop offset="1" stop-color="#054380" stop-opacity="0"/></radialGradient>
<radialGradient id="earth" cx="${cx}" cy="${cy}" r="${R}" gradientUnits="userSpaceOnUse"><stop offset=".84" stop-color="#010a16"/><stop offset=".945" stop-color="#021a33"/><stop offset=".985" stop-color="#05427a"/><stop offset="1" stop-color="#1fb4ff"/></radialGradient>
<radialGradient id="hub"><stop stop-color="#35d8ff" stop-opacity=".85"/><stop offset="1" stop-color="#0b8bd8" stop-opacity="0"/></radialGradient>
<radialGradient id="map" cx="460" cy="430" r="640" gradientUnits="userSpaceOnUse"><stop stop-color="#1478ad"/><stop offset="1" stop-color="#083a5c"/></radialGradient>
<linearGradient id="sector" x1="158" y1="34" x2="350" y2="230" gradientUnits="userSpaceOnUse"><stop stop-color="#0b7d9c" stop-opacity=".12"/><stop offset="1" stop-color="#0f9ab8" stop-opacity=".2"/></linearGradient></defs>
<rect width="${W}" height="${H}" fill="url(#sky)"/>
<g fill="url(#map)" opacity=".5">${dots.join("")}</g>
<path d="M158 34A355 355 0 0 1 434 263L358 290A275 275 0 0 0 145 113Z" fill="url(#sector)"/>
<g fill="none" stroke="#1b7fae" stroke-width="1.1" opacity=".38"><circle cx="100" cy="384" r="194"/><circle cx="100" cy="384" r="275"/><circle cx="100" cy="384" r="355"/><circle cx="100" cy="384" r="450"/><circle cx="100" cy="384" r="612"/><path d="M158 34L122 215M0 737L75 761M1500 741Q1610 690 1672 610"/></g>
<path d="M590 63L615 97" stroke="#1488c9" stroke-width="4"/>
<g fill="#19dcff"><circle cx="158" cy="34" r="4.2"/><circle cx="289" cy="175" r="5"/><circle cx="75" cy="761" r="3.4"/><circle cx="141" cy="112" r="2.4"/></g>
<circle cx="289" cy="175" r="16" fill="url(#hub)"/><circle cx="158" cy="34" r="13" fill="url(#hub)"/>
<circle cx="${cx}" cy="${cy}" r="${R + 190}" fill="url(#glow)"/><circle cx="${cx}" cy="${cy}" r="${R}" fill="url(#earth)"/>
<circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="#7fe0ff" stroke-width="1.8" opacity=".7"/>
<g fill="none" stroke="#1c8fc9" stroke-width=".8" opacity=".5">${arcs.join("")}</g>${lights.join("")}</svg>`);
  return out.join("");
}

// ------------------------------------------------------------------ write
const write = (p, data) => writeFileSync(pub(p), data);
write("brand/logo-mark.svg", mark);
write("brand/logo-wordmark.svg", wordmark);
write("brand/logo-primary.svg", lockup(true));
write("brand/logo-compact.svg", favicon);
write("favicon.svg", favicon);
write("favicon.ico", ico(await Promise.all([16, 32, 48].map(async (size) => ({ size, data: await png(favicon, size, size) })))));
for (const s of [16, 32, 48, 96]) write(`favicon-${s}x${s}.png`, await png(favicon, s, s));
for (const s of [192, 512]) write(`icon-${s}.png`, await png(appIcon, s, s));
write("apple-icon.png", await png(appIcon, 180, 180));

const bg = await sharp(Buffer.from(loginBackground())).toBuffer();
write("brand/login-bg.webp", await sharp(bg).resize(2560).webp({ quality: 80 }).toBuffer());
const tag = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630"><rect width="1200" height="630" fill="#010a14" opacity=".5"/><text x="600" y="520" fill="#cfe6f5" font-family="Segoe UI,Roboto,Arial" font-size="24" letter-spacing="4" text-anchor="middle">SEE EVERY THREAT. UNDERSTAND EVERY MOVE.</text></svg>`;
write("brand/og-image.png", await sharp(bg).resize(1200, 630, { fit: "cover" }).composite([{ input: Buffer.from(tag) }, { input: await png(lockup(true), 640, 358), left: 280, top: 110 }]).png().toBuffer());

// Report assets are used by the PDF and DOCX generator.
const assets = resolve(root, "../backend/app/reports/assets");
writeFileSync(resolve(assets, "logo-lockup.png"), await png(lockup(true), 1000, 560));
writeFileSync(resolve(assets, "logo-lockup-light.png"), await png(lockup(false), 1000, 560));
writeFileSync(resolve(assets, "logo-mark.png"), await png(favicon, 256, 256));

// City positions for the map's base layer: texture only, never presented as threat data.
const cities = places.features.map((f) => f.geometry.coordinates.map((v) => Math.round(v * 10) / 10));
writeFileSync(resolve(root, "src/lib/cities.json"), JSON.stringify(cities));
console.log(`Brand assets written, ${cities.length} cities.`);
