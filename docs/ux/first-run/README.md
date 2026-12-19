# First-run usability review (local app)

Screenshots of the real console, captured on 2026-12-18 from `scripts/local-stack.sh --fresh --profile pilot`
(isolated ports, throwaway database, fixture backends, no Docker). Open `index.html` for the annotated
UI map (Thai). Every image in `img/` comes from the running app, not a mock-up.

**Update 2026-12-19: H1, H2, H3 and M1 are fixed.** The `img/after-*.jpg` screenshots were re-captured with the same scripts on fresh stacks. The other images show the state before the fixes and stay as evidence. Decision D-019 records the design. Test matrix row UX-01 lists the tests.

## Method

- A Playwright script (Chromium) walked the first-time path:
  1. bootstrap
  2. users
  3. gateway networks
  4. pool and probe
  5. route and simulate
  6. revision, propose and execute
  7. live traffic
  8. secondary pages
  9. viewer login and a 390 px phone width

  Screens were taken at 1440×900. For each step the script recorded actions, console errors and unlabelled controls.
- A second run skipped *Gateway networks* to see what a newcomer meets (screens 26–28).
- 45 real requests went through the proxy to the two fixture backends. Overview showed the route healthy, 2/2 targets.
- Limits:
  - This is a heuristic review by one reviewer, not a study with users. Confirm H1–H3 with 3–5 pilot users.
  - Chromium only.
  - No keyboard-only or screen-reader pass.

## Path to first live traffic

5 screens (Login → Settings → Upstreams → Routes → Change). 20 required actions, not counting the optional probe and simulate. One required step is not signposted: approving upstream networks.

## Findings

| ID | Screens | Finding | Suggested fix | Status |
|----|---------|---------|---------------|--------|
| H1 | 05, 07, 27, 28 | Approving upstream networks is required but hidden. A pool saves without warning, the probe says `allowed: no`, and the revision turns invalid with `destination_not_allowed`. Nothing links to Settings → Gateway networks. | Warn on pool save. Offer admins an "approve 127.0.0.0/8" action. Link from the revision error. | Fixed: pool `network_warnings`, Upstreams banner, pre-filled Settings link, revision hint |
| H2 | 02 | Empty Overview after bootstrap gives no starting point. Proxy *not ready* and a red topology box appear on a healthy fresh install. "No routes yet." has no link. | First-run checklist until revision 1 is active. Neutral colour before the first publish. | Fixed: Overview checklist, *waiting for first publish*, neutral topology |
| H3 | 24, 25 | At 390 px the sidebar never collapses. Content is clipped with no scroll, and *Create draft* and the row actions are unreachable. Only ImportView has a media query. | Collapse nav under ~760 px. Make tables scroll and forms stack. | Fixed: menu under 760 px, scrolling tables, stacked forms |
| M1 | 01 | `pattern="[a-z0-9._-]{3,64}"` on the bootstrap username is invalid under the `v` flag browsers now use. Client-side validation is silently off and the first screen logs a console error. The server still validates. | Escape the hyphen: `[a-z0-9._\-]{3,64}`. | Fixed, with a test that compiles every `pattern` with `v` |
| M2 | 09, 26 | The route form before any pool shows an empty Pool select. Submitting only gives the browser's "Please select an item in the list." | Empty state with a "create a pool" link, and a disabled button with a reason. | Open |
| M3 | 11–13 | Publishing takes three buttons on two pages with no step indicator. The change page shows raw JSON. Nothing says how to test after *Execute*. | Step bar. After success, show a `curl -H "Host: …"` hint and a link to Overview. Fold the JSON into details. | Open |
| M4 | 27 | The *verified* badge on the probe result shows even when every target failed. Newcomers read it as "passed". | Summarise the result ("0 of 1 targets usable"). Explain the data source separately. | Open |
| M5 | 03, 04 | Grant role and scope selects have no label (visual or accessible). "Add" is vague. *Disable* shows on your own row although the server refuses self-disable. | Labelled "Add grant" controls. Hide *Disable* on self. | Open |
| M6 | 17 | The import map repeats the same three warnings on every mapping (27 lines for 9 rows). | Group shared warnings per server block or in the summary. | Open |
| L1 | 05 | Network textareas have no example. | Multi-line placeholder and a docs link. | Open |
| L2 | 18 | Empty Swarm page shows an empty *Cluster* select, with no link to the enrollment guide. | Hide the select when there are no clusters. Add the link. | Open |
| L3 | 22 | The audit log shows raw action keys and truncated ids. | Human labels and resource links. | Open |
| L4 | 01 | First load logs a 401 from the session probe. | Treat 401 from `/me` as the logged-out state. | Open |

## Keep

- The bootstrap copy explains the restriction.
- Every save notice explains draft → publish.
- Probe and simulator results are real and explained.
- An invalid revision cannot be published, and the diff is always shown first.
- The viewer gets a reduced nav and dashes instead of errors.
- Import states up front that nothing is created until *Create drafts*.
- Overview after publish answers the key questions on one screen.

## After the fixes (re-captured 2026-12-19)

- Bootstrap form: no console error from the `pattern` any more. The only one left is the 401 from the session probe (L4).
- Skipping networks:
  - The pool still saves.
  - Upstreams says right away that the gateway will refuse `127.0.0.1:38081` and offers *Approve 127.0.0.1/32*.
  - That link opens Settings with the address added and a "Review, then Save" notice.
  - The invalid revision explains the fix and links to Upstreams and Settings.
- Overview:
  - It starts at "0 of 5 done" and ticks steps from real state.
  - The pool step stays open while a target is unapproved.
  - The checklist disappears once the first route serves traffic.
- At 390 px:
  - A top bar with a menu button replaces the sidebar.
  - The routes form fits the screen, and tables scroll.
  - The page is no wider than the screen.

The M2–M6 and L1–L4 findings are still open (see docs/STATUS.md).
