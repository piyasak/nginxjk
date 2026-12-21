# Landing page: study and copy strategy

The page lives in `site/` and is published by `.github/workflows/pages.yml`. This note explains why it is built and worded the way it is, so later edits keep the same intent. The patterns below are generic and common to many open-source project pages. No other project's design, wording or branding was copied.

## 1. Who the page is for

| Reader | Arrives from | Wants to know in 10 seconds | Next step we offer |
|---|---|---|---|
| **Site owner, not a proxy expert** (the customer from D-022) | A recommendation, a search | "Can I put my site online without learning nginx?" | See how it works (4 steps and the map) |
| **Ops or DevOps engineer** evaluating tools | GitHub, a forum post | Self-hosted? License? What does it need? Is it real? | Copy the install command, read the status |
| **Contributor or tester** | GitHub | Where to report, how to help | Issues, pull requests, the lab runbook |
| **Someone who already uses it** | A bookmark | How to say thanks | Star, coffee (if configured) |

The first reader decides the tone, because the product exists for them. Technical proof (post-quantum TLS, mTLS, Swarm operations) is there for the second reader, but lower on the page and in plain words.

## 2. Patterns that work for open-source project pages

1. **Say the outcome first, the technology second.** The headline describes what the reader gets ("put your websites online by drawing a map"), not the stack. "Rust", "Pingora" and "Axum" are not in the headline.
2. **One-line install above the fold.** Engineers judge a project by how fast they can try it. The command is copyable and has a short line on what it needs.
3. **Show the real product.** Screenshots of the actual console, including its *DEMO PROFILE* banner, rather than mock-ups. They prove the feature exists and set honest expectations.
4. **Before / after in the reader's words.** "Know which path goes to which server? That's enough" reuses how customers describe their need (D-022).
5. **Trust signals that can be checked.** License, self-hosted, no outside calls by default, and links to the license, threat model and status page. No logos of users we don't have, no star counts, no testimonials.
6. **Honest status section.** List what is tested on every change and what is *not proven yet* (multi-node lab, independent audit, macOS). For infrastructure software this builds more trust than claims, and it matches the repository rule not to claim unverified results.
7. **A clear way to contribute.** Three concrete actions (report, send a change, test in a lab) instead of a generic "contributions welcome".
8. **Ask for support after the value is shown.** The support section is near the end and in the footer area. No pop-ups, banners or countdowns.
9. **Bilingual from the start.** The primary customers read Thai; the code and docs are English. The page switches between them, remembers the choice and defaults to the browser's language.

## 3. Donation strategy

- **Channel:** Buy Me a Coffee, chosen by the maintainer. The username is one setting in `site/app.js` (`CONFIG.buyMeACoffee`). While it is empty or invalid, every coffee button is hidden and has no link, so visitors never see a broken button. `scripts/site-check.mjs` tests both cases.
- **Plain link, no widget.** The button is an ordinary link styled on the page. No Buy Me a Coffee script, iframe or logo is loaded, so the page keeps its strict Content-Security-Policy and makes no third-party requests until someone clicks.
- **Wording.** "RustGate is free and will stay free. If it saves you time, you can help keep it maintained." It is followed by "Coffee is optional and does not buy support or features", which avoids implying a support contract.
- **Star first.** "Star on GitHub" is the primary button: it is free and helps others find the project. Coffee is the secondary button.
- **GitHub Sponsor button.** `.github/FUNDING.yml` (`buy_me_a_coffee: JKWEBNGINX`) makes GitHub show a Sponsor button on the repository too. If the username changes, change it in both places.
- **What we avoid:** guilt wording, pop-ups, fake goals or progress bars, paywalled features, and implying that donors get priority on security fixes.

## 4. Copy rules

- Short sentences and common words. Explain terms the first reader may not know (for example, "HTTPS" is shown as a choice, not a protocol lecture).
- Every claim must be true in the code today. Each feature line was checked against the repository (for example, the role names come from `crates/domain/src/roles.rs`, and "checks the plan as you type" describes `POST /sites/check`). When a feature changes, update the page in the same change.
- No numbers that go stale silently (test counts, performance figures) unless they link to the evidence.
- Thai text is written for Thai readers, not word-for-word. Product names (RustGate, Docker Swarm, Let's Encrypt) and commands stay in English.

## 5. Privacy and security of the page

- Static HTML, CSS and JS, all served from the same origin. CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'`.
- No cookies, analytics, fonts or scripts from other hosts. The only stored value is the language choice in `localStorage`.
- Text is inserted with `textContent` only. The repository and coffee settings are checked against strict patterns before they are used in links.

## 6. Measuring success without tracking visitors

- GitHub repository **Insights → Traffic**: views, unique visitors, referring sites, and clones.
- Stars, forks, issues and pull requests opened by new people.
- Buy Me a Coffee's own dashboard, if used.
- Questions in issues show where the page or the docs are unclear. Fix the copy there first.

If analytics are ever needed, choose a self-hosted, cookie-less option, add it to the CSP explicitly, and say so in the page footer.

## 7. Maintenance checklist

- After a UI change, re-capture `docs/images/` and regenerate `site/assets/*.webp` (1400 px wide, WebP quality about 82).
- Add the Thai string for every new `data-i18n` key; `make site-check` fails if one is missing.
- Run `make site-check` (also in CI). It checks desktop and phone sizes in both languages, outside requests, console errors, broken images, overflow, copy and the coffee setting.
- Keep the status section in step with `docs/STATUS.md`.
