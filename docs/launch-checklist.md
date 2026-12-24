# Launch checklist — trending the *right* way

Goal: maximum qualified attention (Bitcoin developers, wallet teams,
researchers) with zero reputation damage. In Bitcoin's culture, *being seen
to follow the process is the credibility* — spam destroys the exact asset
this project needs.

## Phase 0 — repository (do first, all in your own repo)
- [ ] Create GitHub repo `bitcoin-q-migrate` under your account; push `main`.
- [ ] Settings → enable **Discussions** (categories: Announcements, General,
      Ideas, Polls optional) and Issues; add topics:
      `bitcoin`, `post-quantum`, `bip-360`, `bip-361`, `shrincs`, `wallet-security`.
- [ ] Replace placeholders: `CITATION.cff` repository URL, author name/email
      in `bip-draft/` and outreach drafts. BIP editors require a real author
      email — set one you actually monitor.
- [ ] Create the repo's first Discussion (Announcements) using
      `docs/outreach/delving-bitcoin-post.md` content, condensed.
- [ ] Open 3 starter Issues *in your own repo* from templates:
      (1) "Review request: prior-art elimination", (2) "Threat-model review",
      (3) "Prototype: Regtest harness roadmap". Self-opened review-request
      issues with checklists (`audits/reviewer-checklist.md`) invite serious
      reviewers far better than drive-by PRs elsewhere.

## Phase 1 — Delving Bitcoin (protocol design)
- [ ] Post the Delving draft. Reply to every technical comment; log
      objections in `research/` updates. Pin links to repo + vectors.

## Phase 2 — bitcoindev mailing list (BIP-2/3 vetting)
- [ ] Send the mailing-list draft **after** Delving feedback; reference that
      thread. Expect hard questions; answer with specs/tests, not marketing.
- [ ] Wait ≥1–2 weeks of list discussion before any BIPs PR. Editors check
      that the draft "has been sent to the mailing list" (BIP-2).

## Phase 3 — bitcoin/bips PR
- [ ] Fork `bitcoin/bips`, branch, add `bip-draft/` as
      `bip-<youralias>-qmigrate-migration-safety-envelope.mediawiki`
      (**never self-assign a number**), PR with `docs/outreach/bips-pr-description.md`.
- [ ] Address editor feedback; update draft in-repo via PRs.

## Phase 4 — amplification (community and social channels)
- [ ] English social announcement (`docs/social-post.md`) — honest framing:
      "research proposal submitted for review", never "Bitcoin adopted…".
- [ ] Bitcoin Optech newsletter tip (they cover PQ drafts), Stacker News
      post linking Delving + mailing list threads, wallet-dev outreach
      (PRs to *wallet* repos only when there's working code for them).
- [ ] Conference/community talks framed as "migration safety", with live
      adversarial-test demo (destination-swap rejection is a great demo).

## Never do
- ❌ PR/issues on `bitcoin/bitcoin` for a paper (Core CONTRIBUTING: consensus
  changes need list discussion + numbered BIP first; paper PRs get closed).
- ❌ Mass-mentioning developers, engagement-bait claims ("Satoshi-approved",
  "Bitcoin will adopt"), or implying endorsements that don't exist.
- ❌ Multiple competing PRs for the same change (Core explicitly discourages).

## Success metrics (first 90 days)
Qualified reviewers engaged · prior-art confirmations/refutations logged ·
independent implementations of MSE-1 validator · mailing-list thread depth ·
editors accepting the BIP draft for review. Stars follow substance.
