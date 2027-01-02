---
slug: /
title: Signet manual
sidebar_label: Home
hide_table_of_contents: true
hide_title: true
description: Learn how Signet lets an application act on your behalf while you keep control of your accounts.
---

import ChapterArt from '@site/src/components/ChapterArt';
import Link from '@docusaurus/Link';

<div className="manual-home">

<div className="manual-intro">
<div>
<h1>Understand <span>Signet</span></h1>

A customer returns an item. How do you let Clara, your support assistant, refund that payment without handing over the key to your whole shop?

</div>
<Link className="play-link" to="/playground-guide/">Try a refund in your browser <span aria-hidden="true">→</span></Link>
</div>

<div className="chapters">
<Link to="/learn/anatomy/">
<ChapterArt scene="wallet"/>
<small>01 / Anatomy</small>
<strong>Inside a Signet Wallet</strong>
<span>Where does the account key stay when Clara asks for a refund?</span>
</Link>
<Link to="/learn/delegation/">
<ChapterArt scene="grant"/>
<small>02 / Delegation</small>
<strong>Give Clara limited access</strong>
<span>Follow three refunds and see why the wallet turns down the smallest one.</span>
</Link>
<Link to="/learn/trust-model/">
<ChapterArt scene="trust"/>
<small>03 / Trust</small>
<strong>What the wallet can check</strong>
<span>Could Signet tell whether the customer actually returned the item?</span>
</Link>
</div>

## What would you like to do?

<div className="manual-paths">
<section>

<span id="understanding-signet" />

## [Learn](learn/index.md)

Follow a refund from the first request to the moment you withdraw permission.

</section>
<section>

<span id="try-signet" />

## [Start](getting-started.md)

New wallet owner? [Try a decision](getting-started.md) with sample data or [set up your own wallet](wallet-owners/setup.md).

</section>
<section>

<span id="operator-tutorials" />

## [Use](use.md)

Connect accounts, review requests and change what a caller may do.

</section>
<section>

<span id="build-an-app" />

## [Build](build.md)

As an app developer, [make a first call](build.md#make-your-first-call). As a pack maintainer, [add a provider operation](pack-maintainers/first-pack.md).

</section>
<section>

<span id="set-up-your-wallet" />

## [Operate](operate.md)

As an operator, [check a local wallet](operate.md#check-a-local-wallet) before hosting it or planning a move.

</section>
<section>

## [Reference](reference/index.md)

Look up a command, a request field or a task outcome.

</section>
</div>

<span id="maintain-a-manifest-pack" />

## Already working with Signet?

[Review a pending approval](wallet-owners/owner-companion.md) · [Resume an app task](app-developers/continuation.md) · [Review a pack](pack-maintainers/review.md) · [Diagnose a failed request](troubleshooting.md)

</div>
