// Turns the snippets of docs/FORWARD-AUTH.md into a site that compose.yaml can start. So it is
// the guide itself that is tested, and not a copy of it. Around the snippets comes what else a
// real site has, from extras/: none of that may lead around powgate.
//
//   node prepare.mjs nginx        or caddy, or traefik
//
// Every snippet that belongs into a file says so in its first line. The files are written to
// generated/, and the images for compose.yaml to .env.

import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const proxy = process.argv[2];
if (!["traefik", "caddy", "nginx"].includes(proxy)) {
  console.error("usage: node prepare.mjs traefik|caddy|nginx");
  process.exit(2);
}

const read = (...path) => readFileSync(join(HERE, ...path), "utf8");

function write(path, text) {
  const file = join(HERE, "generated", path);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);
}

// The snippet of the guide whose first line is "# <title>".
const snippets = [...read("../../../docs/FORWARD-AUTH.md").matchAll(/^```\w+\n([^]*?)^```$/gm)];
function snippet(title) {
  const found = snippets.map(([, text]) => text).filter((text) => text.startsWith(`# ${title}\n`));
  if (found.length !== 1) throw new Error(`the guide has ${found.length} snippets "${title}"`);
  return found[0];
}

// Replaces something that a reader of the guide would replace.
function fillIn(text, from, to) {
  if (text.split(from).length !== 2) throw new Error(`"${from}" is not there exactly once`);
  return text.replace(from, () => to);
}

// Adds lines at the end of the last block of `text`.
function atTheEnd(text, lines) {
  const end = text.lastIndexOf("}");
  return `${text.slice(0, end)}\n${lines}${text.slice(end)}`;
}

const powgate = fillIn(snippet("/etc/powgate/config.yaml"), "proxy: traefik ", `proxy: ${proxy} `);
write("powgate.yaml", `${powgate}\nroutes:\n  - { prefix: "/healthz", action: pass }\n`);

write("www/.keep", "");
if (proxy === "nginx") {
  write("etc/nginx.conf", read("extras/nginx.conf"));
  write("etc/powgate.conf", snippet("/etc/nginx/powgate.conf"));
  const site = snippet("/etc/nginx/conf.d/example.com.conf");
  write("etc/conf.d/example.com.conf", atTheEnd(site, read("extras/nginx.server.conf")));
  write("etc/htpasswd", "somebody:{PLAIN}secret\n");
  write("www/site.css", "/* A file of the site. */\n");
  write("www/maintenance.html", "A file of the site: we will be back soon.\n");
  write("www/not-found.html", "A file of the site: there is no such page.\n");
}
if (proxy === "caddy") {
  const site = snippet("/etc/caddy/Caddyfile");
  const shop = snippet("/etc/caddy/Caddyfile, in the block of example.com");
  const inside = `${shop}\n${read("extras/Caddyfile.site")}`.replace(/^(?=.)/gm, "\t");
  write("etc/Caddyfile", `${read("extras/Caddyfile")}\n${atTheEnd(site, inside)}`);
}
if (proxy === "traefik") {
  write("etc/traefik.yaml", snippet("/etc/traefik/traefik.yaml"));
  const routers = snippet("/etc/traefik/dynamic/powgate.yaml");
  const tls = "tls: &tls { options: modern }";
  write("etc/dynamic/powgate.yaml", fillIn(routers, "tls: &tls {}", tls));
  write("etc/dynamic/site.yaml", read("extras/traefik.yaml"));
  // For ../traefik/compose.labels.yaml.
  const labels = snippet("compose.yaml, for the service powgate").replace(/^(?=.)/gm, "    ");
  write("labels.yaml", `services:\n  powgate:\n${labels}`);
}

// A certificate for example.com that only exists for this test. Caddy and Traefik make one
// themselves.
write("letsencrypt/live/example.com/.keep", "");
const certificates = join(HERE, "generated/letsencrypt/live/example.com");
const made = spawnSync(
  "openssl",
  ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=example.com"].concat(
    ["-keyout", join(certificates, "privkey.pem"), "-out", join(certificates, "fullchain.pem")],
  ),
  { encoding: "utf8" },
);
if (made.status !== 0) throw new Error(`openssl: ${made.stderr}`);
// The proxy in the container is somebody else.
spawnSync("chmod", ["-R", "a+rX", join(HERE, "generated")]);

// The same images as in the smaller setup, so that there is one place for their versions.
const compose = read("..", proxy, "compose.yaml");
const image = (name) => new RegExp(`^ +image: (${name}:\\S+)`, "m").exec(compose)[1];
writeFileSync(
  join(HERE, ".env"),
  [
    `PROXY=${proxy}`,
    `PROXY_IMAGE=${image(proxy)}`,
    `APP_IMAGE=${image("python")}`,
    `CURL_IMAGE=${image("curlimages/curl")}`,
    "",
  ].join("\n"),
);
console.log(`generated/ has the setup for ${proxy} from docs/FORWARD-AUTH.md`);
