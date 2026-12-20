# Editions and pricing plan

**Status: proposal, nothing decided.** This is a starting plan for the owner. Prices are hypotheses to test with the first customers, not results of market research. None of the paid features below exist in the code yet. This is not legal or tax advice; check the licensing and invoicing points with a lawyer and an accountant before selling.

## 1. Principles

1. **Everything released today stays free.** All merged code is published under Apache-2.0, and those versions stay Apache-2.0 for everyone. Only new code can be offered under another license.
2. **The free edition must be complete for one team running one Swarm.** A small business should be able to run RustGate in production without paying.
3. **Never charge for safety.** HTTPS, post-quantum TLS, approvals, audit, security fixes and the SOC basics stay free. Charging for them would push people toward less safe setups.
4. **Charge where the buyer has a budget and a clear reason.** Paid features target organizations (single sign-on, many customers, compliance, high availability) and service providers, not the individual site owner.
5. **A licence problem never stops traffic.** If a paid licence expires or can't be verified, the gateway keeps serving the last published configuration. Only paid management features become read-only.
6. **No phone-home.** Licences are verified offline, which keeps the promise "no outside calls by default".

## 2. Editions

| | **Community** | **Business** | **Partner** (service providers) | **Enterprise** |
|---|---|---|---|---|
| For | One team, one Swarm | Companies with an IT department | IT service providers and resellers managing many customers | Regulated or large organizations |
| License | Apache-2.0, free | Commercial subscription | Commercial subscription | Commercial contract |
| Support | Community (GitHub issues) | Business-hours support | Business-hours support, partner channel | Agreed response times, named contact |

### Feature matrix

"Built" means it exists in this repository today. "PRD P1" means it is already listed as a P1 item in `RustGate-PRD.md`.

| Feature | Community | Business | Partner | Enterprise | State |
|---|:-:|:-:|:-:|:-:|---|
| Websites wizard, map editor, Go live | ✓ | ✓ | ✓ | ✓ | Built |
| Automatic HTTPS (ACME) and certificate upload | ✓ | ✓ | ✓ | ✓ | Built |
| Versioned publish, approvals, simulator, rollback | ✓ | ✓ | ✓ | ✓ | Built |
| Post-quantum TLS on every link | ✓ | ✓ | ✓ | ✓ | Built |
| Swarm inventory, scale, drain, rollout via mTLS agent | ✓ | ✓ | ✓ | ✓ | Built |
| SOC: Falco events, rules, incidents, notifications | ✓ | ✓ | ✓ | ✓ | Built |
| nginx import | ✓ | ✓ | ✓ | ✓ | Built |
| Built-in roles and audit log | ✓ | ✓ | ✓ | ✓ | Built |
| One-command install, backup and restore drill | ✓ | ✓ | ✓ | ✓ | Built |
| English and Thai | ✓ | ✓ | ✓ | ✓ | Built (Websites screens) |
| Single sign-on (OIDC, later SAML) and user sync | | ✓ | ✓ | ✓ | Not built; OIDC is PRD P1 |
| Several clusters in one console | | up to 3 | ✓ | ✓ | Not built; PRD P1 |
| Custom roles; rights limited to chosen gateways | | ✓ | ✓ | ✓ | Not built |
| Scheduled backups with retention | | ✓ | ✓ | ✓ | Not built; PRD P1 |
| Git-based deployment approvals; registry and image reports | | ✓ | ✓ | ✓ | Not built; PRD P1 |
| Separate customer workspaces in one console | | | ✓ | ✓ | Not built |
| Own logo and colours (white label) | | | ✓ | ✓ | Not built |
| Per-customer usage and change reports | | | ✓ | ✓ | Not built |
| Signed audit export, incident PDF reports | | | | ✓ | Not built; PRD P1 |
| Long audit retention, export to security tools (SIEM) | | | | ✓ | Not built |
| Standby controller with automatic failover | | | | ✓ | Not built |
| Long-term-support releases, signed hardened images | | | | ✓ | Not built |

The Partner edition matters most for RustGate. Customers who don't know proxies usually hire an IT service provider, so the provider is often the real buyer. One provider can bring many sites.

## 3. Pricing (hypotheses)

Prices are in Thai baht for the first market. Set US dollar prices separately for other markets instead of converting. Prices exclude VAT.

| Edition | Unit | Starting hypothesis | Notes |
|---|---|---|---|
| Community | – | Free | Donations welcome (Buy Me a Coffee) |
| Business | Per installation (one controller), per year | ฿24,000/year (about ฿2,000/month), up to 3 clusters | Yearly billing keeps invoicing simple |
| Partner | Per customer workspace, per month | ฿400 per workspace/month, minimum 5 workspaces | Grows with the provider's business; easy to pass on to their customers |
| Enterprise | Contract | From ฿250,000/year | Price depends on clusters, support level and compliance needs |

**Why these units.** Customers don't think in routes or requests, so per-request pricing would confuse them. Per installation is simple for one company. Per workspace follows the value for a service provider. Avoid per-website pricing, because it punishes exactly the usage we want.

**How to test the prices.**
- Talk to 5–10 service providers and IT teams before building. Ask what they pay today for the work RustGate replaces (setting up nginx, renewing certificates, emergency fixes).
- Offer 3–5 "design partners" the Partner edition at a discount for the first year, in exchange for feedback and a reference.
- If almost nobody objects to the price, it is probably too low. If most say no, check the value story before cutting the price.

## 4. Services (can start now, no new code)

| Service | Starting hypothesis |
|---|---|
| Installation and first websites set up remotely | ฿15,000–40,000 one-time, depending on the number of sites and servers |
| Migration from an existing nginx setup (uses nginx import) | Quoted per project |
| Support subscription for Community users | ฿3,000/month, business hours, best effort |
| Training in Thai (half day, for an IT team) | ฿10,000–20,000 per session |
| Health check of an existing installation | ฿8,000 one-time |

Services bring in revenue before any paid feature exists, and they show which features customers would pay for.

## 5. How the paid code is licensed and delivered

- **Open core.** The free core stays in this repository under Apache-2.0. Paid features live in separate private modules (for example `crates/ee-*` in a private repository) under a commercial licence (an end-user licence agreement). The public build never depends on them.
- **Extension points in the core.** Add small, open interfaces that paid modules plug into: an authentication provider interface (local login today, OIDC in the paid module), a tenancy scope on gateways, and a report export hook. These interfaces are useful to everyone, and they keep the core fully working on its own.
- **Licence file, verified offline.** A licence is a small signed file (Ed25519) naming the customer, edition, limits and expiry. The controller verifies it with a public key built into the paid build. It never contacts a licence server.
- **Expiry.** 30 days' warning in the console. After expiry, paid management screens become read-only; traffic, HTTPS renewal, approvals and security alerts keep working. Renewing restores everything without a restart.
- **Contributions.** Contributions to the free core stay Apache-2.0, and the paid code is separate, so a Developer Certificate of Origin (`Signed-off-by` on commits) is enough. Ask for a contributor licence agreement only if you plan to move contributed code into the paid edition.
- **Name.** Check that "RustGate" can be registered as a trademark in Thailand and your other markets before spending on marketing. Other products may already use the name. A trademark also stops forks from selling under your name, which Apache-2.0 allows otherwise.

## 6. Rollout

| Phase | What | Exit condition |
|---|---|---|
| 0. Now | Free Community edition, donations, paid services (section 4) | First paying service customer |
| 1. Validate | Interviews; 3–5 design partners, mostly service providers | At least 3 say yes to a price, in writing |
| 2. First paid release | Extension points in the core; Partner edition (customer workspaces, white label); OIDC single sign-on | Design partners in production; licence expiry behaviour tested |
| 3. Business | Several clusters in one console, custom roles, scheduled backups | 10 paying installations or workspaces |
| 4. Enterprise | Signed audit export, PDF reports, SIEM export, standby controller, LTS | First enterprise contract signed |

Before each paid release, finish the real-world lab (`docs/lab-testing.md`). Selling a product whose multi-node behaviour hasn't been tested is a risk for both sides.

## 7. Wording changes when the paid edition launches

The landing page currently says "RustGate is free and will stay free" and that coffee "does not buy support or features". When a paid edition exists, change them to:
- "The core of RustGate is free and open source, and stays that way. Business, Partner and Enterprise editions add features for larger teams and service providers."
- Keep the note that coffee is a thank-you and does not buy support or features.
- Keep the line under the feature list, "Every feature on this page is free and open source under Apache-2.0", true: paid features go in the Editions section, never in that list.

Also add a short "Editions" section with the matrix above, and say clearly in the README which features are in the free core.

## 8. Risks

| Risk | Mitigation |
|---|---|
| Someone forks the free core and sells it | Allowed by Apache-2.0. Compete on the paid modules, support and the trademark, not on restricting the core |
| The community feels features are being held back | Keep the principles in section 1 public. Never move a free feature into a paid edition |
| A paid licence check breaks production | The expiry design in section 5, plus tests that traffic continues after expiry |
| Building paid features before the core is proven | Phase 1 validation, and the lab run before phase 2 |
| Tax and invoicing | Thai VAT registration and tax invoices (including e-Tax invoices) once revenue passes the threshold; ask an accountant |

## 9. Decisions for the owner

1. Agree or change the principles in section 1, especially "never charge for safety".
2. Choose which edition to build first. This plan suggests Partner.
3. Set the first prices to test (section 3).
4. Start offering services now (section 4)?
5. Check the RustGate trademark.
6. Decide when to update the landing page wording (section 7).
