# Changelog

## [0.31.0](https://github.com/overfolder/overslash/compare/v0.30.2...v0.31.0) (2026-12-29)


### Features

* Cloud Run IAM for hosted MCP gateways, on by default ([#958](https://github.com/overfolder/overslash/issues/958)) ([e9d73e9](https://github.com/overfolder/overslash/commit/e9d73e9b5bd2927a5cbdea8bed3258065a2b67d6))
* **infra:** shared gateway database and on/off switch for hosted MCP gateways ([#952](https://github.com/overfolder/overslash/issues/952)) ([681ff21](https://github.com/overfolder/overslash/commit/681ff21ba9fb4797a30df48e2b357cacacfe3324))
* **infra:** upgrade the API's Cloud SQL instance to Postgres 18 ([#965](https://github.com/overfolder/overslash/issues/965)) ([9709de9](https://github.com/overfolder/overslash/commit/9709de97d23273ede16311a506c09c893372121e))
* **mcp:** platform-hosted WhatsApp and Telegram gateways ([#880](https://github.com/overfolder/overslash/issues/880)) ([3be3807](https://github.com/overfolder/overslash/commit/3be3807e2aaee89664595d3009cd6116222fb771))
* **permissions:** sensitive actions — auto-approve opt-in for private-data reads ([#943](https://github.com/overfolder/overslash/issues/943)) ([0717160](https://github.com/overfolder/overslash/commit/0717160e0bdb4eb376cf7812139f6fed62d5db21))
* **templates:** hosted Telegram gateway tools, 2FA header credential, release-tool confirm fix ([#959](https://github.com/overfolder/overslash/issues/959)) ([d6b71fa](https://github.com/overfolder/overslash/commit/d6b71fad980348d0e2d8d9b222cd30e101b44b5a))
* **templates:** let an org name its WhatsApp linked devices ([#957](https://github.com/overfolder/overslash/issues/957)) ([8b07918](https://github.com/overfolder/overslash/commit/8b0791813f70a5ad13bcb0ba353364157778bf81))
* **templates:** one permission key for the Telegram and WhatsApp pairing tools ([#969](https://github.com/overfolder/overslash/issues/969)) ([7b61a79](https://github.com/overfolder/overslash/commit/7b61a79a9036d6e20ac271a52a4402a00e3acc2c))


### Bug Fixes

* **actions:** a cancelled async call is not re-dialled after a worker shutdown ([#970](https://github.com/overfolder/overslash/issues/970)) ([624eee4](https://github.com/overfolder/overslash/commit/624eee4014aa0930eaeb18acfa908e00baf8e493))
* **approvals:** keep deliver: "url" on approved calls and mint at replay ([#964](https://github.com/overfolder/overslash/issues/964)) ([a5cb404](https://github.com/overfolder/overslash/commit/a5cb404aead9853e9393d4269eb51a0aaddfdb56))
* **approvals:** remember a glob character in the agent's value as itself ([#971](https://github.com/overfolder/overslash/issues/971)) ([c4b374e](https://github.com/overfolder/overslash/commit/c4b374e3f17342d96bf52341a10d0d96989530ab))
* **ci:** unblock decision allocation and keep placeholders out of workflows ([#954](https://github.com/overfolder/overslash/issues/954)) ([d3de156](https://github.com/overfolder/overslash/commit/d3de15686ff59491469a4650e7e42824b14da16e))
* **mcp:** show the in-client approval dialog for overslash_read ([#953](https://github.com/overfolder/overslash/issues/953)) ([6345237](https://github.com/overfolder/overslash/commit/63452372f6a236e06e77c89572c0798eb1aa4fa3))
* **release:** check out .sql files with LF so the Windows build finds the sqlx cache ([#944](https://github.com/overfolder/overslash/issues/944)) ([43651ea](https://github.com/overfolder/overslash/commit/43651ea895754b869cf631dc23e50c96be822d1e))
* **templates:** short approval labels for MCP tools ([#951](https://github.com/overfolder/overslash/issues/951)) ([8833b9c](https://github.com/overfolder/overslash/commit/8833b9c676b15c189b0677abf1ee3897c55d58d1))

## [0.30.2](https://github.com/overfolder/overslash/compare/v0.30.1...v0.30.2) (2026-12-13)


### Bug Fixes

* **deps:** bump rustls to 0.23.49, allow its ClientConfig::builder deprecation in the PQ test ([#938](https://github.com/overfolder/overslash/issues/938)) ([2f7bf45](https://github.com/overfolder/overslash/commit/2f7bf45cd357170a5653139077fef6be46ba8ad9))
* **deps:** bump serde_json to 1.0.157, move serde off yanked 1.0.229 ([#935](https://github.com/overfolder/overslash/issues/935)) ([5a74b19](https://github.com/overfolder/overslash/commit/5a74b19ffdc6ef32aefacdee29bd38bf729635b5))
* **oauth:** share MCP OAuth AS consent + code stores across replicas via Valkey ([#929](https://github.com/overfolder/overslash/issues/929)) ([d89174f](https://github.com/overfolder/overslash/commit/d89174f93b7ac56d099f677c956011a812aa1329)), closes [#927](https://github.com/overfolder/overslash/issues/927)

## [0.30.1](https://github.com/overfolder/overslash/compare/v0.30.0...v0.30.1) (2026-12-05)


### Bug Fixes

* **audit:** record service create/update/delete and MCP client lifecycle ([#924](https://github.com/overfolder/overslash/issues/924)) ([eba6e34](https://github.com/overfolder/overslash/commit/eba6e34bcda7e0d9b28457d3034a0ae7efb82def))

## [0.30.0](https://github.com/overfolder/overslash/compare/v0.29.0...v0.30.0) (2026-12-04)


### Features

* **tls:** require hybrid post-quantum key exchange on outbound TLS ([#916](https://github.com/overfolder/overslash/issues/916)) ([b5cdd90](https://github.com/overfolder/overslash/commit/b5cdd90e645c1a81fc4cc021d4f17ccc8c4745e9))

## [0.29.0](https://github.com/overfolder/overslash/compare/v0.28.0...v0.29.0) (2026-11-24)


### Features

* **auth:** per-org opt-in to accept the callback time in the admin step-up ([#908](https://github.com/overfolder/overslash/issues/908)) ([31a4fce](https://github.com/overfolder/overslash/commit/31a4fced33e36395420222ef13224330d1d0a3c0))


### Bug Fixes

* **api:** non-admins see and manage only their own user tree ([#909](https://github.com/overfolder/overslash/issues/909)) ([fa58ead](https://github.com/overfolder/overslash/commit/fa58ead5f52981f86e2869f7fb35193d2f2c303b))
* **mcp:** finish an elicitation whose approval was resolved elsewhere ([#906](https://github.com/overfolder/overslash/issues/906)) ([8322fac](https://github.com/overfolder/overslash/commit/8322facbdd1baf3efde3689c7fdf5b60d9c8a9f6))

## [0.28.0](https://github.com/overfolder/overslash/compare/v0.27.0...v0.28.0) (2026-11-23)


### Features

* **infra:** declare secret rotation and alert on version age (CASA 6.7.1) ([#858](https://github.com/overfolder/overslash/issues/858)) ([fd8d37f](https://github.com/overfolder/overslash/commit/fd8d37f1f6928d81cfd9d2f202551a809ac6a558))
* **infra:** wake the dev Cloud SQL instance from the deploy trigger ([#883](https://github.com/overfolder/overslash/issues/883)) ([0f97572](https://github.com/overfolder/overslash/commit/0f975725a43d78b3d0c3af6592c4463c67a38123))
* **instance:** Instance Admin panel at /instance ([#881](https://github.com/overfolder/overslash/issues/881)) ([4b0ab1d](https://github.com/overfolder/overslash/commit/4b0ab1db82230f29b791e3c507d010bc6a602805))
* **instance:** match the instance audit controls to the org audit log ([#882](https://github.com/overfolder/overslash/issues/882)) ([0a0a89c](https://github.com/overfolder/overslash/commit/0a0a89c24a529e304e2ae3bed6acda0d9d3417b4))
* **services:** Langfuse reads split by API generation — v4 default, v3 legacy fallback ([#893](https://github.com/overfolder/overslash/issues/893)) ([52239c2](https://github.com/overfolder/overslash/commit/52239c2c0d92a1baa29c360f8b95412a3bb6cceb))


### Bug Fixes

* **api:** route the display resolver and IdP endpoints through the SSRF guard ([#898](https://github.com/overfolder/overslash/issues/898)) ([a342abb](https://github.com/overfolder/overslash/commit/a342abb2bc57dd1375265c3ddf516af04011fa31))
* **deps:** bump quinn, rustix and SvelteKit to clear OSV advisories ([#889](https://github.com/overfolder/overslash/issues/889)) ([ca3fab7](https://github.com/overfolder/overslash/commit/ca3fab71b52994126c6d38a867bd03e831f06ca3))
* **deps:** clear the dependency audit and container image scan ([#899](https://github.com/overfolder/overslash/issues/899)) ([ce02682](https://github.com/overfolder/overslash/commit/ce026820421b29427a3afd033ee42679ac48f2ca))
* **deps:** except RUSTSEC-2026-0459 lockfile phantom from OSV scan ([#878](https://github.com/overfolder/overslash/issues/878)) ([9def346](https://github.com/overfolder/overslash/commit/9def346bb330d5bed5f079278cd0f4ff114e5680))
* **infra:** bump the OTel collector sidecar to 0.165.0 ([#890](https://github.com/overfolder/overslash/issues/890)) ([415a36c](https://github.com/overfolder/overslash/commit/415a36cc8825d34540920f4f495a10923df62bb4))

## [0.27.0](https://github.com/overfolder/overslash/compare/v0.26.0...v0.27.0) (2026-11-07)


### Features

* **audit:** time-range picker and server-side CSV/JSONL export of the whole range ([#866](https://github.com/overfolder/overslash/issues/866)) ([f7ece96](https://github.com/overfolder/overslash/commit/f7ece96e654bf29102702262772b4f932fb394d0))
* **infra:** keep the BuildKit cache out of Container Scanning ([#871](https://github.com/overfolder/overslash/issues/871)) ([e0be343](https://github.com/overfolder/overslash/commit/e0be343464450e6280e33b06468ecb0f0011a85b))
* **infra:** scan container images and triage findings daily ([#857](https://github.com/overfolder/overslash/issues/857)) ([b796846](https://github.com/overfolder/overslash/commit/b796846d231182efa65866be9bc1c185bb98fce6))
* **secrets:** require a fresh sign-in to reveal a secret value ([#860](https://github.com/overfolder/overslash/issues/860)) ([0aa1e53](https://github.com/overfolder/overslash/commit/0aa1e53bbfdcc99996715ba111b8c4c4947b200b))


### Bug Fixes

* **dashboard:** return signed-out deep links to their page after login ([#855](https://github.com/overfolder/overslash/issues/855)) ([f904b15](https://github.com/overfolder/overslash/commit/f904b15752424c4f65f6c0a259ece62cef8e6b45))
* **deps:** bump hyper to 1.9.0 to drop unmaintained pin-utils ([#867](https://github.com/overfolder/overslash/issues/867)) ([5684c96](https://github.com/overfolder/overslash/commit/5684c9698a0bc7231aa93a36b7d5f308e32b8b39)), closes [#856](https://github.com/overfolder/overslash/issues/856)
* **deps:** bump hyper to drop unmaintained pin-utils ([#859](https://github.com/overfolder/overslash/issues/859)) ([790483d](https://github.com/overfolder/overslash/commit/790483dcd53cf770356dbc89c22eed384e57f2af))
* **infra:** point the Cloud Run probes at a DB-free /livez ([#870](https://github.com/overfolder/overslash/issues/870)) ([7985ab1](https://github.com/overfolder/overslash/commit/7985ab129ed3e6f2ae58c60a9dceb34d9fa0056b))

## [0.26.0](https://github.com/overfolder/overslash/compare/v0.25.0...v0.26.0) (2026-10-30)


### Features

* **approvals:** org-configurable default Allow & Remember expiry (7 days) ([#846](https://github.com/overfolder/overslash/issues/846)) ([489e684](https://github.com/overfolder/overslash/commit/489e684d30a2d6ebdfa66af1fd674bf945c512e1))
* **dashboard:** single Allow split button with duration menu on approval detail ([#844](https://github.com/overfolder/overslash/issues/844)) ([eb94af6](https://github.com/overfolder/overslash/commit/eb94af661410a15af82d2e6b3085d88ac2b2c2b1))
* **infra:** make Cloud Run services public via invoker_iam_disabled ([#840](https://github.com/overfolder/overslash/issues/840)) ([72eecab](https://github.com/overfolder/overslash/commit/72eecab0ec529e7d970e4c9ce9d2ff36efcfb25f))
* **infra:** prod uptime check + [P0] API Down; /health fails on DB down, TCP probes ([#843](https://github.com/overfolder/overslash/issues/843)) ([9376ce7](https://github.com/overfolder/overslash/commit/9376ce7d632c0056674e950d5b048c1ea31e0ac1))
* **infra:** remove default-SA Editor and set project org policies ([#841](https://github.com/overfolder/overslash/issues/841)) ([050d5ec](https://github.com/overfolder/overslash/commit/050d5ecfed9a4529763bfeb51ee08c40881f64ed))
* **templates:** info.summary as a one-line catalog tagline ([#847](https://github.com/overfolder/overslash/issues/847)) ([7b5b9ea](https://github.com/overfolder/overslash/commit/7b5b9ea7a137cd4d1fec10382f1ff9006ceba238))


### Bug Fixes

* **deps:** bump block-buffer 0.12.1, except 0.10.4 and deepmerge ([#842](https://github.com/overfolder/overslash/issues/842)) ([5fab14f](https://github.com/overfolder/overslash/commit/5fab14f4ccb97813f4ca63f8e8d073bf2132b5b2))
* **slack:** name channels in approval summaries, log resolver misses ([#845](https://github.com/overfolder/overslash/issues/845)) ([04489f8](https://github.com/overfolder/overslash/commit/04489f81c0e4d47785842fd6d2e2f70e827b4ccf))

## [0.25.0](https://github.com/overfolder/overslash/compare/v0.24.0...v0.25.0) (2026-10-27)


### Features

* **auth:** org OAuth credentials no longer take over built-in sign-in unless opted in ([#837](https://github.com/overfolder/overslash/issues/837)) ([bf8293a](https://github.com/overfolder/overslash/commit/bf8293abff6ce5eb6deadf070ae093ff5719c720))
* **templates:** subactions — classify overloaded actions per item ([#836](https://github.com/overfolder/overslash/issues/836)) ([1beb42e](https://github.com/overfolder/overslash/commit/1beb42e0fbe67624e3d61c15711fb1730888db94))

## [0.24.0](https://github.com/overfolder/overslash/compare/v0.23.0...v0.24.0) (2026-10-26)


### Features

* **auth:** admin-class mutations need a fresh IdP sign-in (CASA 3.3.1, 2.4.1) ([#823](https://github.com/overfolder/overslash/issues/823)) ([338d608](https://github.com/overfolder/overslash/commit/338d6084b4f5a08ab6e540de550c18b20501bdea))
* **infra:** least-privilege IAM for secrets and Cloud SQL; document LB-only ingress ([#815](https://github.com/overfolder/overslash/issues/815)) ([f6b93d8](https://github.com/overfolder/overslash/commit/f6b93d8e811736bfaf0a902644865c356c71c3dd))
* **metabase:** create, update and delete saved questions ([#833](https://github.com/overfolder/overslash/issues/833)) ([81a6023](https://github.com/overfolder/overslash/commit/81a60234714d10b871cf094d3161b93755b4e952))
* **slack:** call Slack's Web API instead of its MCP server ([#814](https://github.com/overfolder/overslash/issues/814)) ([37eb608](https://github.com/overfolder/overslash/commit/37eb6087cc0f594b242b5da2c36a51fabd6a5219))


### Bug Fixes

* **auth:** enrolling an MCP client as an org admin needs the admin step-up ([#831](https://github.com/overfolder/overslash/issues/831)) ([9193e4f](https://github.com/overfolder/overslash/commit/9193e4f381d068fa892b52fbead03ebafafac44e))
* **auth:** never take the callback time as an IdP sign-in's auth_time ([#832](https://github.com/overfolder/overslash/issues/832)) ([a485230](https://github.com/overfolder/overslash/commit/a485230ce8c5f96379d9b70cbe7ebb08af73b17a))
* **dashboard:** audit user filter names users by email, not display name ([#824](https://github.com/overfolder/overslash/issues/824)) ([6b2705b](https://github.com/overfolder/overslash/commit/6b2705b81ed0cfbbe6e05275a5b37510b9198de6))
* **deps:** bridge ctutils RUSTSEC-2026-0385 through the cooldown ([#816](https://github.com/overfolder/overslash/issues/816)) ([256ede5](https://github.com/overfolder/overslash/commit/256ede58afff31086ef9523df377aca112d400e6))
* **deps:** bridge happy-dom GHSA-834v-8h66-3h79 through the cooldown ([#828](https://github.com/overfolder/overslash/issues/828)) ([fbf5ee4](https://github.com/overfolder/overslash/commit/fbf5ee4a0b1a46287a1a47efed7acd9f72fe9645))
* **deps:** bump ctutils to 0.4.4 now instead of bridging the cooldown ([#825](https://github.com/overfolder/overslash/issues/825)) ([d741cfc](https://github.com/overfolder/overslash/commit/d741cfc9e5012e98cacfb5a8775b41baf543e1ce))
* **deps:** bump happy-dom to 21.0.4; except crypto-bigint RUSTSEC-2026-0387 ([#834](https://github.com/overfolder/overslash/issues/834)) ([cefb8e3](https://github.com/overfolder/overslash/commit/cefb8e3662990579303c95f919130f076688a2ce))
* **deps:** storybook 10.6.2; webpki emSign fixes (cooldown waived) ([#813](https://github.com/overfolder/overslash/issues/813)) ([13fa9fc](https://github.com/overfolder/overslash/commit/13fa9fc02c16e985a52312d800409892127d89a0))
* **infra:** adopt and harden the &lt;project&gt;_cloudbuild buckets ([#811](https://github.com/overfolder/overslash/issues/811)) ([3ef3584](https://github.com/overfolder/overslash/commit/3ef3584ad124bf24c9907246bf24a8fc011a5b3d))

## [0.23.0](https://github.com/overfolder/overslash/compare/v0.22.0...v0.23.0) (2026-10-19)


### Features

* **services:** GitHub template requests classic OAuth scopes, works with either client ([#802](https://github.com/overfolder/overslash/issues/802)) ([b300be0](https://github.com/overfolder/overslash/commit/b300be0f6518e5e4e4666d3633ece3217e236f68))


### Bug Fixes

* **connections:** an account-matched reconnect never shrinks the existing connection ([#806](https://github.com/overfolder/overslash/issues/806)) ([697b6db](https://github.com/overfolder/overslash/commit/697b6db1416ca8dbce1e69e0274e5644e401fd1b))
* **connections:** never account-match a connection whose scopes are unknown ([#808](https://github.com/overfolder/overslash/issues/808)) ([f230d4a](https://github.com/overfolder/overslash/commit/f230d4aa0b5be9de3b880b14d1f666109d1497de))
* **connections:** reconnect updates the existing connection instead of duplicating it ([#804](https://github.com/overfolder/overslash/issues/804)) ([b03fade](https://github.com/overfolder/overslash/commit/b03fade58b906aec3e40679c1d8b0be55552d665))
* **mcp:** answer a completed URL elicitation with its outcome, not the link ([#803](https://github.com/overfolder/overslash/issues/803)) ([16e3979](https://github.com/overfolder/overslash/commit/16e39796442340b85cbb8b775099d0aea8487f89))

## [0.22.0](https://github.com/overfolder/overslash/compare/v0.21.1...v0.22.0) (2026-10-16)


### Features

* **api:** friendly "you're connected" page at the end of OAuth ([#795](https://github.com/overfolder/overslash/issues/795)) ([055c20e](https://github.com/overfolder/overslash/commit/055c20ee7023fca6e74815a21e3d9816de35fc4e))
* **oversla-sh:** only redirect to Overslash domains ([#792](https://github.com/overfolder/overslash/issues/792)) ([e95c6f5](https://github.com/overfolder/overslash/commit/e95c6f5ccf19168aabd5cebcd5c0651d892ab80d))


### Bug Fixes

* **api:** always send a User-Agent upstream ([#793](https://github.com/overfolder/overslash/issues/793)) ([71239df](https://github.com/overfolder/overslash/commit/71239dfd6daf4258d927caf6ad63c04242006414))

## [0.21.1](https://github.com/overfolder/overslash/compare/v0.21.0...v0.21.1) (2026-10-15)


### Bug Fixes

* **infra:** let the prod API mint oversla.sh short links ([6026903](https://github.com/overfolder/overslash/commit/6026903f51576ab7aef214b5f4b9495ba907d4e7))
* **infra:** let the prod API mint oversla.sh short links ([5056ab1](https://github.com/overfolder/overslash/commit/5056ab14c63b90047c45a4d824493697e6ac60f0))
* **oauth:** use Slack's user-token OAuth flow ([993e5c4](https://github.com/overfolder/overslash/commit/993e5c46969a791227e36614c47d3f3182bba8f6))

## [0.21.0](https://github.com/overfolder/overslash/compare/v0.20.0...v0.21.0) (2026-10-15)


### Features

* **dashboard:** show OAuth app setup values and link the org-wide guide ([#786](https://github.com/overfolder/overslash/issues/786)) ([0ce4b10](https://github.com/overfolder/overslash/commit/0ce4b10539a6f7fedcbed8facd8b28be73f226c6))
* **infra:** move the cache to Memorystore for Valkey 9.1 with IAM auth ([#779](https://github.com/overfolder/overslash/issues/779)) ([1b76ac5](https://github.com/overfolder/overslash/commit/1b76ac51d5aec423a612b98f96f0cdb07c449646))
* **infra:** provider-list services OAuth clients, read from env on prod ([#781](https://github.com/overfolder/overslash/issues/781)) ([f4720fe](https://github.com/overfolder/overslash/commit/f4720fe889a4d4af27cc95dde49f0de939bb2a40))


### Bug Fixes

* **deps:** bump rustls to 0.23.46 (RUSTSEC-2026-0346..0349) ([#787](https://github.com/overfolder/overslash/issues/787)) ([82afc62](https://github.com/overfolder/overslash/commit/82afc624ac0928256f5fd97545a4256a07c37663))
* **mcp:** say the roster is a snapshot and hint the post-OAuth probe ([#783](https://github.com/overfolder/overslash/issues/783)) ([67ec6cc](https://github.com/overfolder/overslash/commit/67ec6ccd321a48e66ba4c6e4e505f6c5a1be2692))
* **services:** connect hint's REST probe reaches instances awaiting setup ([#788](https://github.com/overfolder/overslash/issues/788)) ([d9ac48a](https://github.com/overfolder/overslash/commit/d9ac48a2ac2917ddeb81c5c18985c59255656356))

## [0.20.0](https://github.com/overfolder/overslash/compare/v0.19.0...v0.20.0) (2026-10-14)


### Features

* **identity:** address users by UUID or email, never display name ([#776](https://github.com/overfolder/overslash/issues/776)) ([bb9a221](https://github.com/overfolder/overslash/commit/bb9a221b5411221fe0ed9793f5b5fee880f52f9b))

## [0.19.0](https://github.com/overfolder/overslash/compare/v0.18.1...v0.19.0) (2026-10-14)


### ⚠ BREAKING CHANGES

* **webhooks:** receivers verifying X-Overslash-Signature must switch to the v1 scheme (HMAC-SHA256 over "<timestamp>.<raw body>").

### Features

* **audit:** record upstream response sizes to tune buffering caps ([#765](https://github.com/overfolder/overslash/issues/765)) ([cfeb6a6](https://github.com/overfolder/overslash/commit/cfeb6a66a70254cb079a6e0e2630d81fc9d775dc))
* **dashboard:** let reauth consent rename into a new agent ([#756](https://github.com/overfolder/overslash/issues/756)) ([7b42a13](https://github.com/overfolder/overslash/commit/7b42a138a5d365972fccb273142bd41792e942ab))
* **dashboard:** migrate to SvelteKit 3 ([#757](https://github.com/overfolder/overslash/issues/757)) ([285db69](https://github.com/overfolder/overslash/commit/285db690c1eaebd69bd209efdf136989d42fe583))
* enable AUTH and transit encryption on Memorystore (CASA 6.7.1) ([#769](https://github.com/overfolder/overslash/issues/769)) ([777d8ac](https://github.com/overfolder/overslash/commit/777d8ac8394e515af59acb5163160536f301d136))
* **infra:** serve the API LB over IPv6, with the /64 throttle pinned on the edge-header path ([#772](https://github.com/overfolder/overslash/issues/772)) ([dfac92c](https://github.com/overfolder/overslash/commit/dfac92cbb12b5816ada98dbc95070a1b12d997a1))
* **infra:** TLS 1.2+ SSL policy and baseline Cloud Armor on API LB (CASA 4.1.1) ([#768](https://github.com/overfolder/overslash/issues/768)) ([4d460be](https://github.com/overfolder/overslash/commit/4d460be143039710b6ec35c7985caabbcd857452))
* **search:** collapse instance fan-out, one catalog row per template, boost named services ([#763](https://github.com/overfolder/overslash/issues/763)) ([46c68be](https://github.com/overfolder/overslash/commit/46c68beb42d27c553d3585b9984c8fdc0aee233f))
* **services:** holded attachments via multipart staged uploads ([#766](https://github.com/overfolder/overslash/issues/766)) ([d5ede28](https://github.com/overfolder/overslash/commit/d5ede28b369fdcecc48f9b97db60d4b447b9cc32))
* **services:** holded bank reconciliation ([#764](https://github.com/overfolder/overslash/issues/764)) ([0757b04](https://github.com/overfolder/overslash/commit/0757b04172283a597fb49a88905388fb8455be6a))
* **webhooks:** stop sending the replayable legacy X-Overslash-Signature ([#762](https://github.com/overfolder/overslash/issues/762)) ([250d88b](https://github.com/overfolder/overslash/commit/250d88b87ccdeee426dc28a1f8f1f8e950135f29))


### Bug Fixes

* **actions:** pass the streamed inline body as a Payload ([#773](https://github.com/overfolder/overslash/issues/773)) ([7d2852b](https://github.com/overfolder/overslash/commit/7d2852b50a387e357a763abe519658ba599f568c))
* **actions:** scrub injected credentials out of upstream responses ([#767](https://github.com/overfolder/overslash/issues/767)) ([123319a](https://github.com/overfolder/overslash/commit/123319a3e6426fe412eee154bdb970897151ceee))
* **deps:** bump quinn-proto to 0.11.18, time-box unsafe-libyaml ignore ([#758](https://github.com/overfolder/overslash/issues/758)) ([8034a1b](https://github.com/overfolder/overslash/commit/8034a1bb7dce0fa217bb86a6083d92e3193b6394))
* **deps:** bump source-map-js to 1.2.2 (GHSA-68fv-2mgg-jv7q) ([#751](https://github.com/overfolder/overslash/issues/751)) ([43736c3](https://github.com/overfolder/overslash/commit/43736c3bd6a729ba20d84723094955627a573734))
* **search:** short query tokens only match a service name exactly ([#774](https://github.com/overfolder/overslash/issues/774)) ([fdcdca7](https://github.com/overfolder/overslash/commit/fdcdca72e6d3017ccfedf4ba6f32d4a2728ce487))

## [0.18.1](https://github.com/overfolder/overslash/compare/v0.18.0...v0.18.1) (2026-10-06)


### Bug Fixes

* **mcp:** carry the answering client's IP on elicitation resolve + call ([#744](https://github.com/overfolder/overslash/issues/744)) ([a515af0](https://github.com/overfolder/overslash/commit/a515af0baa7fc3e0e511dace43c4314c3d73cfd2))
* **mcp:** loop back to the local process and carry the caller's IP ([#742](https://github.com/overfolder/overslash/issues/742)) ([74b2053](https://github.com/overfolder/overslash/commit/74b20536ea5543f60db732a733e678afaba85abf))

## [0.18.0](https://github.com/overfolder/overslash/compare/v0.17.0...v0.18.0) (2026-10-05)


### Features

* **api:** whoami returns user name/email and agent name ([#731](https://github.com/overfolder/overslash/issues/731)) ([7a58aff](https://github.com/overfolder/overslash/commit/7a58aff16dbbee54a0b399f35566a24cc6c30f14))
* **audit:** secret request audit rows name the secret ([#730](https://github.com/overfolder/overslash/issues/730)) ([06c98ee](https://github.com/overfolder/overslash/commit/06c98eef0f484a2ca82a9f9714b8ece6773560e4))
* leave org with full cleanup + admin remove-member UI ([#733](https://github.com/overfolder/overslash/issues/733)) ([9ce18ef](https://github.com/overfolder/overslash/commit/9ce18ef84b0515e6e16f024905b4b7b0fdc0a521))
* **ops:** sweep the database for cross-user and cross-org references ([#738](https://github.com/overfolder/overslash/issues/738)) ([c67f5fa](https://github.com/overfolder/overslash/commit/c67f5faa53147c691419e3c8cfaad4d7019d8202))


### Bug Fixes

* **api:** take the client IP from an LB-stamped header behind the prod GCLB ([#734](https://github.com/overfolder/overslash/issues/734)) ([cfa2fd8](https://github.com/overfolder/overslash/commit/cfa2fd8afd59d0bfe6b193f80916d6daa0b1162c))
* **deps:** bump devalue to 5.9.4 and xxhash-rust to 0.8.18 (audit) ([#732](https://github.com/overfolder/overslash/issues/732)) ([dcda2f8](https://github.com/overfolder/overslash/commit/dcda2f8442f6333abae1d9d598ff62140684a80c))
* **security:** gate same-org approval, permission-rule and service-instance reads by relationship ([#737](https://github.com/overfolder/overslash/issues/737)) ([8a0450b](https://github.com/overfolder/overslash/commit/8a0450b47ec744e74f886d2a383a103e0f0d5695))
* **security:** one binding policy per stored reference; fence owner-blind getters ([#735](https://github.com/overfolder/overslash/issues/735)) ([518f512](https://github.com/overfolder/overslash/commit/518f512e2b5db1c3d28f09c8be38652ed9e103e7))
* **services:** a binding to a deleted secret reverts the service to needs setup ([#736](https://github.com/overfolder/overslash/issues/736)) ([f0a5b9f](https://github.com/overfolder/overslash/commit/f0a5b9f25235fc717f041b421165cbe8d0ac9e08))

## [0.17.0](https://github.com/overfolder/overslash/compare/v0.16.0...v0.17.0) (2026-10-05)


### Features

* **invites:** include the MCP connect commands in the invite email ([#721](https://github.com/overfolder/overslash/issues/721)) ([8ab0fc4](https://github.com/overfolder/overslash/commit/8ab0fc40ae775c410e79a3562638990990e05757))


### Bug Fixes

* **connections:** a service can only pin — and only uses — its owner's OAuth connection ([#723](https://github.com/overfolder/overslash/issues/723)) ([659d9ff](https://github.com/overfolder/overslash/commit/659d9ff2605d90a28e2a25c1b2bacb00014adb27))
* **secrets:** per-user vaults — a binding can no longer reach another user's secret ([#722](https://github.com/overfolder/overslash/issues/722)) ([9565591](https://github.com/overfolder/overslash/commit/9565591e911d449a5a9b9046e195a7cd90c67335))

## [0.16.0](https://github.com/overfolder/overslash/compare/v0.15.0...v0.16.0) (2026-10-02)


### Features

* **services:** Langfuse reads on self-hosted instances ([#716](https://github.com/overfolder/overslash/issues/716)) ([a4dd1ae](https://github.com/overfolder/overslash/commit/a4dd1aecd90527eeb2f08b310109367c5f8cba43))


### Bug Fixes

* **infra:** make the deploy guard's fail-open explicit ([#715](https://github.com/overfolder/overslash/issues/715)) ([532c49e](https://github.com/overfolder/overslash/commit/532c49e197d8543a684ac669f6e23954cb7bc7fd))
* **infra:** raise the API's Cloud Run memory to 2Gi in dev and prod ([#717](https://github.com/overfolder/overslash/issues/717)) ([2fa71f0](https://github.com/overfolder/overslash/commit/2fa71f0206a79fed432d58429d7a73790aeff911))

## [0.15.0](https://github.com/overfolder/overslash/compare/v0.14.0...v0.15.0) (2026-10-01)


### Features

* **infra:** enable the Live Map in production ([1d97f0a](https://github.com/overfolder/overslash/commit/1d97f0a7c23eeee5aef8ac8d4316834e6cb04221))
* **infra:** exempt named operators' Terraform secret reads from the access alert ([#711](https://github.com/overfolder/overslash/issues/711)) ([0f9eab1](https://github.com/overfolder/overslash/commit/0f9eab1e1f680d3cbf94c62bc1276c231f5eb90a))


### Bug Fixes

* **infra:** skip the API deploy when its commit is no longer the branch tip ([#710](https://github.com/overfolder/overslash/issues/710)) ([6cc5bd1](https://github.com/overfolder/overslash/commit/6cc5bd1a53c437d47d5eaf7c20eb95ef7dec7519))
* **services:** org-level and group-shared instances open by id again ([#712](https://github.com/overfolder/overslash/issues/712)) ([39ff4bb](https://github.com/overfolder/overslash/commit/39ff4bb1d4e9317430a3392b0c4156d3e5c0baba))

## [0.14.0](https://github.com/overfolder/overslash/compare/v0.13.0...v0.14.0) (2026-10-01)


### Features

* **auth:** server-side dashboard sessions (CASA 2.2.1–2.2.3) ([#698](https://github.com/overfolder/overslash/issues/698)) ([d377255](https://github.com/overfolder/overslash/commit/d3772557b110aee7dddf506b46a0b6c25656a1e4))
* **bi:** terraform-owned BigQuery federation over prod Postgres ([#688](https://github.com/overfolder/overslash/issues/688)) ([9a0e16b](https://github.com/overfolder/overslash/commit/9a0e16b46be2a5eef6b12763155703273b4723ad))
* **dashboard:** allowed sign-in domains as pills, example.org placeholder ([#705](https://github.com/overfolder/overslash/issues/705)) ([fde6006](https://github.com/overfolder/overslash/commit/fde600665cedcac81c1275bc926c1bad540115c7))
* **dashboard:** free-unlimited toggle on /billing/new-team for instance admins ([#702](https://github.com/overfolder/overslash/issues/702)) ([238068d](https://github.com/overfolder/overslash/commit/238068d9df4d341dcae09b6456dd33d41229f242))
* **dashboard:** icon rail sidebar and sub-nav Org Settings ([#699](https://github.com/overfolder/overslash/issues/699)) ([a3f0efa](https://github.com/overfolder/overslash/commit/a3f0efa81c8901fa819d5a3801d5602d8723cb67))
* **dashboard:** suggest mcp-add for non-Claude clients in connect tip ([#687](https://github.com/overfolder/overslash/issues/687)) ([4ba9b89](https://github.com/overfolder/overslash/commit/4ba9b894ca5f50114ccd1e3ce7bf736f250ddabb))
* **email:** send attachments through gateway-staged uploads ([#703](https://github.com/overfolder/overslash/issues/703)) ([70b93ab](https://github.com/overfolder/overslash/commit/70b93ab58904a8122c8a8a376cd8c2d28f5cc47f))
* **groups:** one Google service account per instance; orgs connect by signing in with Google ([#701](https://github.com/overfolder/overslash/issues/701)) ([8e2ba6b](https://github.com/overfolder/overslash/commit/8e2ba6b64e370619719b5dab89f319480a642372))
* **groups:** provision groups from an IdP's group claim ([#665](https://github.com/overfolder/overslash/issues/665)) ([0dc1478](https://github.com/overfolder/overslash/commit/0dc1478b15605d567fa61e142f91480fd04b4f2f))
* **groups:** sync Google Workspace Directory groups ([#696](https://github.com/overfolder/overslash/issues/696)) ([0a35b78](https://github.com/overfolder/overslash/commit/0a35b78de5e314675845162e9e60b88160cd0b88))
* **infra:** audit-log secret access to a retained bucket and alert on unexpected reads ([#694](https://github.com/overfolder/overslash/issues/694)) ([163a7c9](https://github.com/overfolder/overslash/commit/163a7c984d432116fd5fb751eaffc0b795d46ad1))
* **infra:** require TLS, deletion protection and pgAudit on Cloud SQL ([#693](https://github.com/overfolder/overslash/issues/693)) ([ada8151](https://github.com/overfolder/overslash/commit/ada81514477da39c3ab49dc4f11c54ca4bd7e891))
* **mcp:** speak MCP 2026-07-28 alongside 2025-06-18, with approval dialogs as multi round-trip requests ([#683](https://github.com/overfolder/overslash/issues/683)) ([f1da6c3](https://github.com/overfolder/overslash/commit/f1da6c391ea803059d1a0a764882a5d09284637f))
* **mcp:** URL hand-offs always answer with a reason, and never return a used-up link ([#691](https://github.com/overfolder/overslash/issues/691)) ([d0f5465](https://github.com/overfolder/overslash/commit/d0f5465d9ed0e69703c676c32f77d770ed72151a))
* **mcp:** URL-mode elicitation for auth, credential, setup and opted-out approval links ([#690](https://github.com/overfolder/overslash/issues/690)) ([eb04377](https://github.com/overfolder/overslash/commit/eb04377c8bee784f1f43161c472e45409a76ab78))
* **rate-limit:** log each deny once per window, cap the total, key IPv6 by /64 ([#697](https://github.com/overfolder/overslash/issues/697)) ([26c0ae7](https://github.com/overfolder/overslash/commit/26c0ae75a1033cc691a8abbb1199ae8b1f283665))
* **rate-limit:** meter sessions, MCP bearers and the OAuth handshake ([#695](https://github.com/overfolder/overslash/issues/695)) ([4147b5b](https://github.com/overfolder/overslash/commit/4147b5be460b6c049689d22532fad5797af7e06b))
* **security:** resolve client IP against trusted proxies, not the leftmost X-Forwarded-For ([#682](https://github.com/overfolder/overslash/issues/682)) ([aca115b](https://github.com/overfolder/overslash/commit/aca115b150ce686845fdb4c65b530dd6260e14f1))
* **services:** every instance endpoint and config field is overridable, behind "Show more options" unless promoted ([#706](https://github.com/overfolder/overslash/issues/706)) ([f9217f0](https://github.com/overfolder/overslash/commit/f9217f004cb9e52edb9c31d523599b6e9ab7f2eb))


### Bug Fixes

* **bi:** gate BigQuery view creation behind bi_publish_views ([#692](https://github.com/overfolder/overslash/issues/692)) ([08a6bbd](https://github.com/overfolder/overslash/commit/08a6bbd83715b16f4ca92bbabadf76838912c503))
* **dashboard:** render PillPicker dropdown in the top layer so tables can't crop it ([#704](https://github.com/overfolder/overslash/issues/704)) ([58ab5e7](https://github.com/overfolder/overslash/commit/58ab5e79e90e19340ce39e8ef29b9010c478d7ae))
* **db:** renumber directory_group_sync migration 127 -&gt; 128 ([5089c4f](https://github.com/overfolder/overslash/commit/5089c4f3f721ab08e328c575f458ffdf576da756))
* **groups:** clean up the directory-only membership 409 message ([#708](https://github.com/overfolder/overslash/issues/708)) ([3f21ca6](https://github.com/overfolder/overslash/commit/3f21ca6e0dcee13fc4ca8059d6880bfa963236c8))
* **security:** Vercel hop names the client in x-overslash-client-ip; never read XFF past it ([#689](https://github.com/overfolder/overslash/issues/689)) ([1b0808f](https://github.com/overfolder/overslash/commit/1b0808f8f3035d490e3351d55474c7b22280dfc5))

## [0.13.0](https://github.com/overfolder/overslash/compare/v0.12.0...v0.13.0) (2026-09-28)


### Features

* **config:** boot interlocks for DEV_AUTH, weak keys and production log level (CASA 6.2.1, 1.2.1) ([#674](https://github.com/overfolder/overslash/issues/674)) ([5abed59](https://github.com/overfolder/overslash/commit/5abed59e41507cc2421e44cf4e9017bb7d681e69))
* **mcp:** ask scope and duration in a follow-up elicitation dialog ([#671](https://github.com/overfolder/overslash/issues/671)) ([b4f0717](https://github.com/overfolder/overslash/commit/b4f0717510ab1cdd2aa14c31c72753b6824e0621))
* **mcp:** elicitation approvals on by default, and an unanswered dialog falls back to the approval URL ([#657](https://github.com/overfolder/overslash/issues/657)) ([3f8ea36](https://github.com/overfolder/overslash/commit/3f8ea36ce4e715c8d2f71b432480a6618feeffdd))
* **oauth-upstream:** require TLS on every MCP OAuth upstream hop (CASA 4.1.1) ([#673](https://github.com/overfolder/overslash/issues/673)) ([af74dfc](https://github.com/overfolder/overslash/commit/af74dfce8b62fdee3602ded78261a707fab2fb76))
* **security:** security headers on the API and the dashboard (CASA 4.x/6.x) ([#663](https://github.com/overfolder/overslash/issues/663)) ([aa57cd0](https://github.com/overfolder/overslash/commit/aa57cd023a39a277230f43a30bfd7fab35fd640a))
* **services:** a Figma service template, and a provider that refreshes where it does not mint ([#647](https://github.com/overfolder/overslash/issues/647)) ([4033b27](https://github.com/overfolder/overslash/commit/4033b2708473d582e3005d6096b5022f4ab1ab9a))
* **services:** a Langfuse service template, built against v4 only ([#656](https://github.com/overfolder/overslash/issues/656)) ([8fc2614](https://github.com/overfolder/overslash/commit/8fc2614fc5c1c65625193795be6669a0f9d4dd2a))
* **services:** a template can offer OAuth or a token, and the instance picks ([#651](https://github.com/overfolder/overslash/issues/651)) ([98eb682](https://github.com/overfolder/overslash/commit/98eb68280958965a2c8463da50c246c228d36925))
* **templates:** let a template relax argument validation per service and action ([#643](https://github.com/overfolder/overslash/issues/643)) ([3ba6ada](https://github.com/overfolder/overslash/commit/3ba6adafd330542348314e2e0942ee59a3e329e3))
* **templates:** nested parameter schemas, JSON-carrying fields, and scope extractors ([#648](https://github.com/overfolder/overslash/issues/648)) ([e530a86](https://github.com/overfolder/overslash/commit/e530a868a8631275b1634a9388a18bb3cb68438c))
* **webhooks:** signed per-attempt timestamps on outbound webhooks (CASA 7.2.3) ([#669](https://github.com/overfolder/overslash/issues/669)) ([8a96efc](https://github.com/overfolder/overslash/commit/8a96efc9c2bbaf0d9df07ee819da196f71f4dd2c))
* **webhooks:** verify endpoint ownership before delivery (CASA 7.1.2) ([#666](https://github.com/overfolder/overslash/issues/666)) ([04a502f](https://github.com/overfolder/overslash/commit/04a502f8c2c309e25956504487ded068f22efe01))


### Bug Fixes

* **api-keys:** take the org from the credential, not the request body ([#654](https://github.com/overfolder/overslash/issues/654)) ([1904e99](https://github.com/overfolder/overslash/commit/1904e99652963b582c702a28e194b336c002af0b))
* **auth:** Secure + __Host-/__Secure- prefixes on every auth cookie (CASA 2.3.1) ([#660](https://github.com/overfolder/overslash/issues/660)) ([90b44df](https://github.com/overfolder/overslash/commit/90b44df0a0eb51cb4946ac7316a98c82c78d3972))
* **config:** treat an empty env var as unset everywhere ([#655](https://github.com/overfolder/overslash/issues/655)) ([ddbb065](https://github.com/overfolder/overslash/commit/ddbb06570a8c33cc09c5be6041e87c9c57127462))
* **docs:** renumber the hidden duplicate D95, and lint indented headings ([#680](https://github.com/overfolder/overslash/issues/680)) ([19aac5b](https://github.com/overfolder/overslash/commit/19aac5bf9fa5a96c5b482f32cb7ef44292531645))
* **oauth:** parse DCR redirect_uris at the boundary (CASA 3.2.2) ([#658](https://github.com/overfolder/overslash/issues/658)) ([420a863](https://github.com/overfolder/overslash/commit/420a863e36178c35dc92dab2ad09d78288339ea9))
* **security:** require TLS on outbound service requests (CASA 4.1.1) ([#662](https://github.com/overfolder/overslash/issues/662)) ([31102ee](https://github.com/overfolder/overslash/commit/31102ee73baf63681d6f1c4e24f76c52512ffda3))
* **security:** route action execution and webhook delivery through the SSRF guard ([#653](https://github.com/overfolder/overslash/issues/653)) ([3064f0d](https://github.com/overfolder/overslash/commit/3064f0da9567a8989fbe8a320f44501695721bf5))
* **security:** route OIDC issuer discovery through the SSRF guard ([#659](https://github.com/overfolder/overslash/issues/659)) ([3fd5a93](https://github.com/overfolder/overslash/commit/3fd5a93aae7b081d379e2788122ee13e986b9b13))
* **validate-input:** don't coerce a serialized array into an object param ([#684](https://github.com/overfolder/overslash/issues/684)) ([1644faf](https://github.com/overfolder/overslash/commit/1644faf6278a96a5442a379ee7aa384cfb332a19))
* **webhooks:** http://localhost registers only if both loopback families are allowed ([#685](https://github.com/overfolder/overslash/issues/685)) ([73ac8de](https://github.com/overfolder/overslash/commit/73ac8de7039b6ce473bb89b0903df70fd94f42ba))
* **webhooks:** HTTPS-only endpoints (CASA 7.1.1) ([#664](https://github.com/overfolder/overslash/issues/664)) ([508b3fe](https://github.com/overfolder/overslash/commit/508b3fec2b7ef4ec7c68ab68ea9eadbae9e84942))

## [0.12.0](https://github.com/overfolder/overslash/compare/v0.11.0...v0.12.0) (2026-09-21)


### Features

* **shortcut:** add the project surface and let a story name its project ([#642](https://github.com/overfolder/overslash/issues/642)) ([e214d30](https://github.com/overfolder/overslash/commit/e214d309c065c5c8b5d9de63a965de8eba5416a4))

## [0.11.0](https://github.com/overfolder/overslash/compare/v0.10.2...v0.11.0) (2026-09-21)


### Features

* **events:** the fleet announces itself, so the Live Map stops drawing a stale one ([#638](https://github.com/overfolder/overslash/issues/638)) ([973d7f8](https://github.com/overfolder/overslash/commit/973d7f8b7b859d672d79702e1fd3c728f30a4e3d))
* **mcp:** collapse the short/long URL pair for MCP callers only ([#627](https://github.com/overfolder/overslash/issues/627)) ([74256e2](https://github.com/overfolder/overslash/commit/74256e25417cdbe76f87f694dd266e8acfd43288))
* **services:** a Holded service template ([#631](https://github.com/overfolder/overslash/issues/631)) ([0a4f4d1](https://github.com/overfolder/overslash/commit/0a4f4d1ff6d373313bd8a550161dd1502b2e83eb))
* **services:** a service does not go live until its credential probe passes ([#637](https://github.com/overfolder/overslash/issues/637)) ([2daefb7](https://github.com/overfolder/overslash/commit/2daefb748d1ace0e6dfdefb6c19602ea387cd44f))
* **services:** setup links and template-declared test actions ([#626](https://github.com/overfolder/overslash/issues/626)) ([0a0e4a8](https://github.com/overfolder/overslash/commit/0a0e4a8139291798ba6d6b2624294ec8523ff677))
* **setup:** a setup link never silently replaces a credential ([#636](https://github.com/overfolder/overslash/issues/636)) ([9129208](https://github.com/overfolder/overslash/commit/91292082c73e9693478f9d135890ecd98b3e2c1e))
* **sql-policy:** a database answers to its name and its id, not just its id ([#630](https://github.com/overfolder/overslash/issues/630)) ([e50149d](https://github.com/overfolder/overslash/commit/e50149d428aab9d94c51806211e32e5397c5d187))


### Bug Fixes

* **dashboard:** an audit row is as wide as the table, not as wide as its text ([#628](https://github.com/overfolder/overslash/issues/628)) ([711bcff](https://github.com/overfolder/overslash/commit/711bcffd78407fe2f32a02898091f4b1cc9bfb38))
* **dashboard:** the screenshot script mints in a fresh org per scenario ([#639](https://github.com/overfolder/overslash/issues/639)) ([488ff82](https://github.com/overfolder/overslash/commit/488ff822912771d277cd612186315d949b6425e3))
* **monitoring:** a latency threshold that reads back our own config is not an alert ([#629](https://github.com/overfolder/overslash/issues/629)) ([96f9642](https://github.com/overfolder/overslash/commit/96f96428450851d21062f1d2174254177bbe2273))

## [0.10.2](https://github.com/overfolder/overslash/compare/v0.10.1...v0.10.2) (2026-09-15)


### Bug Fixes

* **pagination:** a next URL that never names the continuation is not a next page ([#624](https://github.com/overfolder/overslash/issues/624)) ([fdca9a3](https://github.com/overfolder/overslash/commit/fdca9a3c76a9b1c3312964678a1866e2c72f7c2f))
* **permissions,pagination:** a deny is not coverage, and a spent cursor is not a page ([#623](https://github.com/overfolder/overslash/issues/623)) ([a71b1b0](https://github.com/overfolder/overslash/commit/a71b1b052b81ba5b611e3a34ac48c4d80574be21))

## [0.10.1](https://github.com/overfolder/overslash/compare/v0.10.0...v0.10.1) (2026-09-15)


### Bug Fixes

* **dashboard:** route /oauth/* on org subdomains to the API ([#609](https://github.com/overfolder/overslash/issues/609)) ([cb105b8](https://github.com/overfolder/overslash/commit/cb105b8a7133b97f0e7de4b38365d14faadd55ee))

## [0.10.0](https://github.com/overfolder/overslash/compare/v0.9.0...v0.10.0) (2026-09-14)


### Features

* **actions:** a template key used as `service` names the instances you can call ([#597](https://github.com/overfolder/overslash/issues/597)) ([2ee4ceb](https://github.com/overfolder/overslash/commit/2ee4ceba32aba88a0e6930ceddbbc45f61610560))
* **actions:** one vocabulary for paging, and the gateway hands back the next call ([#578](https://github.com/overfolder/overslash/issues/578)) ([36362c7](https://github.com/overfolder/overslash/commit/36362c7572feb9005f70c27cac0291a02bc21620))
* **dashboard:** qualify other users' services with their owner email ([#576](https://github.com/overfolder/overslash/issues/576)) ([29a2c11](https://github.com/overfolder/overslash/commit/29a2c1156a3c8a8e12a56522a399a46c879e7e2c))
* **map:** a service belongs to whoever owns it, and folds with their cluster ([#582](https://github.com/overfolder/overslash/issues/582)) ([8e42767](https://github.com/overfolder/overslash/commit/8e4276754895f9a3ee085085184143238efe2e42))
* **map:** ownership containers, and a cluster folds into its name chip ([#579](https://github.com/overfolder/overslash/issues/579)) ([522a1ab](https://github.com/overfolder/overslash/commit/522a1abbe5dd29e021fcb3134d7dcb5d00c9338e))
* **mcp:** name the caller's connected service types in the tool catalog ([#596](https://github.com/overfolder/overslash/issues/596)) ([f6aaab4](https://github.com/overfolder/overslash/commit/f6aaab4898e3abac8ecba907c202222cc8680dd7))
* **services:** sweep the corpus onto x-overslash-pagination, and page MCP tools ([#599](https://github.com/overfolder/overslash/issues/599)) ([d0df034](https://github.com/overfolder/overslash/commit/d0df034059492fd6f27ac8ff4eb27d588db06263))
* **uploads:** proxy bytes into a service instead of handing out its credential ([#590](https://github.com/overfolder/overslash/issues/590)) ([2397428](https://github.com/overfolder/overslash/commit/23974286e40c4a100794a3e757ba6382f03c0e61))


### Bug Fixes

* **auth:** impersonation records activity on the identity it acts as ([#595](https://github.com/overfolder/overslash/issues/595)) ([ae986a5](https://github.com/overfolder/overslash/commit/ae986a5e7e17dba52eb5fe319f871e95ba47a512))
* **auth:** one actor per human per org ([#581](https://github.com/overfolder/overslash/issues/581)) ([5a5ab34](https://github.com/overfolder/overslash/commit/5a5ab34c1fbfcedda36cd718b026e99e5be5a2d9))
* **db-shell:** fall back to a bearer token when ADC is absent ([#601](https://github.com/overfolder/overslash/issues/601)) ([5cd6507](https://github.com/overfolder/overslash/commit/5cd6507ad7bc5e4ee26b33b92e60b29235e9032d))
* **map:** a container has to be big enough for its own name ([#583](https://github.com/overfolder/overslash/issues/583)) ([2c455d2](https://github.com/overfolder/overslash/commit/2c455d21d69e7f5e8e04b42d6f181d5282fee3d3))
* **map:** a container pushes out what does not belong in it ([#584](https://github.com/overfolder/overslash/issues/584)) ([5a22804](https://github.com/overfolder/overslash/commit/5a228044f35319a13ef65e3308459f239c0da6bd))
* **map:** every overlap is resolved, not negotiated ([#586](https://github.com/overfolder/overslash/issues/586)) ([34ca1ce](https://github.com/overfolder/overslash/commit/34ca1ce323312dd648df9ba01cc80ee81e9cb53f))
* **map:** overlap between containers is resolved, not negotiated ([#585](https://github.com/overfolder/overslash/issues/585)) ([576f716](https://github.com/overfolder/overslash/commit/576f7168c593c43624f154a59db048cab31fd97e))
* **mcp:** keep system service instances out of the caller roster ([#598](https://github.com/overfolder/overslash/issues/598)) ([5a50d38](https://github.com/overfolder/overslash/commit/5a50d3861c411e7153e1aafdee5ef0f10eba4536))
* **mcp:** sweep pending_mcp_elicitations in two phases ([#605](https://github.com/overfolder/overslash/issues/605)) ([993cba3](https://github.com/overfolder/overslash/commit/993cba34528fc588228267405700e3ca217fa6ec)), closes [#600](https://github.com/overfolder/overslash/issues/600)

## [0.9.0](https://github.com/overfolder/overslash/compare/v0.8.0...v0.9.0) (2026-08-27)


### Features

* **whatsapp:** sync template to whatsapp-mcp-docker 0.7.0 ([e85c1e2](https://github.com/overfolder/overslash/commit/e85c1e27bc7655bb5d59a7b13ce168ad76728698))
* **whatsapp:** sync template to whatsapp-mcp-docker 0.7.0 ([9e632dd](https://github.com/overfolder/overslash/commit/9e632dd3dbfbb4b811edaa1ca8ec3c12a1d2e8f4))


### Bug Fixes

* **compact:** keep pagination headers and rank cursor keys above the alphabet ([#572](https://github.com/overfolder/overslash/issues/572)) ([e01ced9](https://github.com/overfolder/overslash/commit/e01ced96461ffba7a341ae77a4de095766d5a8de)), closes [#537](https://github.com/overfolder/overslash/issues/537)

## [0.8.0](https://github.com/overfolder/overslash/compare/v0.7.0...v0.8.0) (2026-08-14)


### ⚠ BREAKING CHANGES

* **actions:** execution result bodies are no longer readable org-wide. A caller who is not the requester, not above them in the chain with write access, and not an org admin now gets 403 from `/v1/approvals/{id}/execution` and `result_redacted: true` (with no body) from the approval detail and list.

### Features

* **actions:** a truncated result is stored and re-fetchable behind a URL ([#547](https://github.com/overfolder/overslash/issues/547)) ([1a25374](https://github.com/overfolder/overslash/commit/1a25374d7b6df6a3d7b5625e8ada63528dc6e6e5))
* **actions:** an action can declare the mode a call defaults to, and the caller still outranks it ([#563](https://github.com/overfolder/overslash/issues/563)) ([0b3ae9f](https://github.com/overfolder/overslash/commit/0b3ae9f8230fed1adf12d00985c498f506d81aa0))
* **actions:** async (non-blocking) action calls (D60) ([#546](https://github.com/overfolder/overslash/issues/546)) ([4a4cbf6](https://github.com/overfolder/overslash/commit/4a4cbf608dca2c3978e8dc542aa56664eefa9eb9))
* **actions:** cache display-param resolvers on a bounded-staleness window (D64) ([#548](https://github.com/overfolder/overslash/issues/548)) ([76a68a1](https://github.com/overfolder/overslash/commit/76a68a16a9e1a2d6f5bb55808da7cdffd3b0c9cd))
* **actions:** deferred downloads via capability URLs (deliver: "url") ([#512](https://github.com/overfolder/overslash/issues/512)) ([4955529](https://github.com/overfolder/overslash/commit/495552975575aadd50113ff2ac339813841c46b4))
* **actions:** execution: "hybrid" — the connection waits on the call, it does not own it (D68) ([#557](https://github.com/overfolder/overslash/issues/557)) ([bec6cc4](https://github.com/overfolder/overslash/commit/bec6cc4b8680cc6002005f819748b3ac9a397e92))
* **actions:** gated async — an approved call runs on the worker, not the connection (D66) ([#553](https://github.com/overfolder/overslash/issues/553)) ([dd03842](https://github.com/overfolder/overslash/commit/dd038427459430f4dfa20558b9716c428e807ba9))
* **actions:** give list-heavy actions a middle gear, and mint the retry into the 502 (D57) ([#543](https://github.com/overfolder/overslash/issues/543)) ([5fdd844](https://github.com/overfolder/overslash/commit/5fdd844bf1e22833f0b32293d6a657a26e00d6aa))
* **actions:** layered call timeouts, and bound the unbounded call path (D56) ([#535](https://github.com/overfolder/overslash/issues/535)) ([b87d0d6](https://github.com/overfolder/overslash/commit/b87d0d62e7c45c08194809c7f338c91b94e9450c))
* **agents:** an agent wears its MCP client's mark, and a stripe of its own ([#560](https://github.com/overfolder/overslash/issues/560)) ([589311a](https://github.com/overfolder/overslash/commit/589311a4f1272fc0138099182738934484415873))
* **dashboard:** label audit-log actors by email ([#517](https://github.com/overfolder/overslash/issues/517)) ([1cd48bb](https://github.com/overfolder/overslash/commit/1cd48bb6dc172be3535759b774097b230c2dfb20))
* **dashboard:** label user identities by email, not IdP display name ([#513](https://github.com/overfolder/overslash/issues/513)) ([9bf6bd0](https://github.com/overfolder/overslash/commit/9bf6bd085e403e2351b7b3550622238309614f96))
* **dashboard:** show the OAuth profile pictures we already fetch ([#549](https://github.com/overfolder/overslash/issues/549)) ([4d927c4](https://github.com/overfolder/overslash/commit/4d927c4b0df817678b760e1c0b9dc0bb76d0b850))
* **events:** approval expiry stops being invisible, and the sweep stays bounded ([#544](https://github.com/overfolder/overslash/issues/544)) ([9fc835d](https://github.com/overfolder/overslash/commit/9fc835d0632b4c017391de08d2faf890888369c7))
* **groups:** auto-approval is a level, not a boolean (D53) ([#522](https://github.com/overfolder/overslash/issues/522)) ([b4893dd](https://github.com/overfolder/overslash/commit/b4893ddd542ab0b9a50590cff2c4cca07e22df7d))
* **identity:** an identifier says who, a name says what to call them ([#562](https://github.com/overfolder/overslash/issues/562)) ([b87fef9](https://github.com/overfolder/overslash/commit/b87fef99094df18d47c903a286672d93c80bd83e))
* **invitations:** pending-invitations section in the dashboard sidebar ([#514](https://github.com/overfolder/overslash/issues/514)) ([24dd988](https://github.com/overfolder/overslash/commit/24dd9887e91e63d435012af8de2b9e8fc660054d))
* **map:** Live Map, on a gated per-call event topic (D57) ([#542](https://github.com/overfolder/overslash/issues/542)) ([23f90b1](https://github.com/overfolder/overslash/commit/23f90b1d887cac3caa3050252e4ca5a57f2d20ae))
* **map:** service nodes draw their catalog mark, and a ball image no longer steals the drag ([#558](https://github.com/overfolder/overslash/issues/558)) ([9ac09d3](https://github.com/overfolder/overslash/commit/9ac09d37a67db6daa2d8bdcee9d9c89217181c04))
* **metabase:** resolve database ids to names in disclosures ([#532](https://github.com/overfolder/overslash/issues/532)) ([0b301d0](https://github.com/overfolder/overslash/commit/0b301d0c04d88abc3474faefe2dfc43709beef0b))
* **resolvers:** resolve MCP params to readable names, canonicalize scope keys (D55) ([#534](https://github.com/overfolder/overslash/issues/534)) ([507ce0e](https://github.com/overfolder/overslash/commit/507ce0ea8e0882d2380f0db309bd0dcfee9ce695))
* **search:** every search term is a composable bubble ([#533](https://github.com/overfolder/overslash/issues/533)) ([419f2cb](https://github.com/overfolder/overslash/commit/419f2cb8cc3de9a5647acb937c61a246d03de007))
* **services:** org-level instances must name a group the creator is in ([#521](https://github.com/overfolder/overslash/issues/521)) ([90bd275](https://github.com/overfolder/overslash/commit/90bd275fabbab55e32005b43259a3c27c20eb674))
* **services:** service templates carry an icon, and we self-host the built-in set ([#550](https://github.com/overfolder/overslash/issues/550)) ([8ba19bf](https://github.com/overfolder/overslash/commit/8ba19bfd926dd86f90e3b71e7cf5d0f8f7955b5a))
* **sql-policy:** a SELECT is a read only while every function it calls is one (D69) ([#559](https://github.com/overfolder/overslash/issues/559)) ([470e261](https://github.com/overfolder/overslash/commit/470e261b17d30eddf4ef220a04cffdf5c5e6e3cb))
* **templates:** lint keys the compiler ignores, at template compile (D67) ([#554](https://github.com/overfolder/overslash/issues/554)) ([753364d](https://github.com/overfolder/overslash/commit/753364dd91f6f2743d6d775163a7f13ca63e061d))


### Bug Fixes

* **actions:** an unconfigured instance says which field, not 401-from-upstream (D60) ([#545](https://github.com/overfolder/overslash/issues/545)) ([c99c5c6](https://github.com/overfolder/overslash/commit/c99c5c6f288c2829d608413c577d3ecefe842d2e))
* **agents:** one name per concept in metabase, and a size hint that fits the caller ([#540](https://github.com/overfolder/overslash/issues/540)) ([bb07c76](https://github.com/overfolder/overslash/commit/bb07c76cfe5bd4e5ac111dc519fe46652524cd15))
* **audit:** record auto_approve_level on service-create group grants ([#531](https://github.com/overfolder/overslash/issues/531)) ([2a402ad](https://github.com/overfolder/overslash/commit/2a402ad97c92a1e605d09559cd928c781483a6c7))
* **auth:** honor Overslash-managed sign-in in the MCP authorize bounce ([#516](https://github.com/overfolder/overslash/issues/516)) ([a2af377](https://github.com/overfolder/overslash/commit/a2af377fc014a7458118fc3759457c30912aee26))
* **build:** compile the SQL policy parser into the container image ([#519](https://github.com/overfolder/overslash/issues/519)) ([47e0505](https://github.com/overfolder/overslash/commit/47e0505032d3b74d182abb6e2bf81dfcb3781a14))
* **build:** keep the API build on E2_HIGHCPU_8 ([#527](https://github.com/overfolder/overslash/issues/527)) ([945570a](https://github.com/overfolder/overslash/commit/945570a83d4858d8d6c2c97e4a1a0cadd52b200f))
* **build:** stop Kaniko OOM-killing the API image build ([#526](https://github.com/overfolder/overslash/issues/526)) ([c3fa6e0](https://github.com/overfolder/overslash/commit/c3fa6e0d1f5c51c6ccf499e55445910f5804d5b4))
* **dashboard:** keep the audit User cell on one line ([#520](https://github.com/overfolder/overslash/issues/520)) ([086a34b](https://github.com/overfolder/overslash/commit/086a34bd33b0ad3a44984caa7848e53f80c1906e))
* **disclosure:** jq error text stops quoting the values redaction hides (D65) ([#552](https://github.com/overfolder/overslash/issues/552)) ([4ae9fb6](https://github.com/overfolder/overslash/commit/4ae9fb626e1e8919c1efce2f86b97c678585d587)), closes [#538](https://github.com/overfolder/overslash/issues/538)
* **infra:** drop timeout_sec from the serverless-NEG backend service ([#528](https://github.com/overfolder/overslash/issues/528)) ([46995b3](https://github.com/overfolder/overslash/commit/46995b3b13948b84a95a97218d5d6b2744946b62))
* **services:** proxy /icons from the app origin, so cloud icons resolve ([#555](https://github.com/overfolder/overslash/issues/555)) ([2c0c2da](https://github.com/overfolder/overslash/commit/2c0c2dac27339d8a25701ea0119bde09d34c0cd2))

## [0.7.0](https://github.com/overfolder/overslash/compare/v0.6.0...v0.7.0) (2026-08-02)


### Features

* **dashboard:** per-env dev favicon + "{env} environment" top ribbon ([#495](https://github.com/overfolder/overslash/issues/495)) ([c3e9ad0](https://github.com/overfolder/overslash/commit/c3e9ad0a77a13061b4375f72e8ba8d565a04b6e3))
* **events:** real-time SSE event stream (GET /v1/events/stream) ([#504](https://github.com/overfolder/overslash/issues/504)) ([a175ce6](https://github.com/overfolder/overslash/commit/a175ce636cdd3473163000e2bd25a063c77d7e54))
* **oauth:** pre-select the account on reconnect via login_hint ([#509](https://github.com/overfolder/overslash/issues/509)) ([8e0b52b](https://github.com/overfolder/overslash/commit/8e0b52b95b1a8156ff535eba3805b0458e5c298f))
* **perms:** editable rule expiry dropdown + show Human rules in Agents view ([#493](https://github.com/overfolder/overslash/issues/493)) ([743b418](https://github.com/overfolder/overslash/commit/743b4184751194d14afa98087cd601532a8d48ed))
* **perms:** lead rule descriptions with the service (and principal) ([#494](https://github.com/overfolder/overslash/issues/494)) ([f9d2396](https://github.com/overfolder/overslash/commit/f9d239638661e4d338c4b4e99a784b146314a17a))
* **sdk:** @overslash/sdk — embed approvals, secret requests and connects in your own product ([#508](https://github.com/overfolder/overslash/issues/508)) ([93ab687](https://github.com/overfolder/overslash/commit/93ab68749670cb48bc02c97e5f41b046a60f2bf4))
* **sql-policy:** Metabase template + D42 SQL content policy (classifier, dynamic risk, per-table keys, column deny-screen) ([#496](https://github.com/overfolder/overslash/issues/496)) ([774340e](https://github.com/overfolder/overslash/commit/774340e50c4cbe09f23874f97deee4dbad05dfbc))
* **tags:** system-derived metadata tags on approvals, executions and audit logs ([#501](https://github.com/overfolder/overslash/issues/501)) ([f75d3c1](https://github.com/overfolder/overslash/commit/f75d3c1d079600da03d8f3b6ec75c877d45f01bf))
* **templates:** resolve deployment-specific values from ${VAR} (D44) ([#503](https://github.com/overfolder/overslash/issues/503)) ([ccf3ec2](https://github.com/overfolder/overslash/commit/ccf3ec24e632d7fb994226f232adc3d8dd169143))


### Bug Fixes

* **version:** report clean version in prod instead of &lt;version&gt;-dev ([#491](https://github.com/overfolder/overslash/issues/491)) ([c33a229](https://github.com/overfolder/overslash/commit/c33a2298cad678e9706c6a2e8057be94216a9769))

## [0.6.0](https://github.com/overfolder/overslash/compare/v0.5.0...v0.6.0) (2026-07-24)


### Features

* **actions:** accept declared parameter aliases before validation ([#460](https://github.com/overfolder/overslash/issues/460)) ([49dbd0e](https://github.com/overfolder/overslash/commit/49dbd0e10948e2390aa45eaccee3de92bd756692))
* **actions:** validate types + enums and coerce args before approvals ([#459](https://github.com/overfolder/overslash/issues/459)) ([7b9991c](https://github.com/overfolder/overslash/commit/7b9991c9371a84797144066b98a00279f2ab704a))
* **api:** report database connectivity from /health and /ready ([#478](https://github.com/overfolder/overslash/issues/478)) ([f186c7b](https://github.com/overfolder/overslash/commit/f186c7b1fc007b04b3f57c9a191a650194bb81fb))
* **approvals:** explicit `primary` disclose flag for hero fields ([#449](https://github.com/overfolder/overslash/issues/449)) ([a15de51](https://github.com/overfolder/overslash/commit/a15de51338863bd2fb6369e36c090d387365ce23))
* **approvals:** one row component, three one-click resolutions, merged action bar ([#488](https://github.com/overfolder/overslash/issues/488)) ([62e8530](https://github.com/overfolder/overslash/commit/62e85308993df9b346f71edcb6460bb8f6418559))
* **byoc:** metadata tags + in-place replace for BYOC OAuth creds ([#455](https://github.com/overfolder/overslash/issues/455)) ([66c44b7](https://github.com/overfolder/overslash/commit/66c44b7642265c5ec89a9384511f8c3a0d7891e9))
* **dashboard:** full-screen Approval Queue + detail page (retire modal) ([#442](https://github.com/overfolder/overslash/issues/442)) ([5329ba8](https://github.com/overfolder/overslash/commit/5329ba886cf732fe6f1974166c5ff0189b14fda9))
* **dashboard:** show the API's release version and commit ([#480](https://github.com/overfolder/overslash/issues/480)) ([3086b4c](https://github.com/overfolder/overslash/commit/3086b4cb0000e94a95af2318a2cf249191ed4f3a))
* **dashboard:** stamp the build on the login page, version on the rail ([#483](https://github.com/overfolder/overslash/issues/483)) ([0c8c566](https://github.com/overfolder/overslash/commit/0c8c5669de8fa3c18f0bf173ace772e8418cc389))
* **e2e:** per-run org isolation + per-instance config, proven by a real email user story ([#467](https://github.com/overfolder/overslash/issues/467)) ([7a99073](https://github.com/overfolder/overslash/commit/7a99073c9b7e721cfea305cde137767a5b3fd3bd))
* **email:** integrate overfwd Mailbox Gateway as an HTTP service ([#458](https://github.com/overfolder/overslash/issues/458)) ([1d7d339](https://github.com/overfolder/overslash/commit/1d7d3394aceae870b94cbadb7cdc63f2a3392ed6))
* **email:** name the IMAP criteria, scope sends per recipient ([#479](https://github.com/overfolder/overslash/issues/479)) ([28fb032](https://github.com/overfolder/overslash/commit/28fb03209607187c76016f123d5243b5a55be795))
* **identity:** name-based impersonation + fold invites into identities ([#487](https://github.com/overfolder/overslash/issues/487)) ([d3e0b37](https://github.com/overfolder/overslash/commit/d3e0b3720a278f08950575107653f40f046b232c))
* **infra:** deploy overfwd as the shared Mailbox Gateway ([#477](https://github.com/overfolder/overslash/issues/477)) ([ca4071b](https://github.com/overfolder/overslash/commit/ca4071b833bf8b6c8a4450d89b7a25b658e66b83))
* **mcp:** an agent can collect the result of an approved action ([#482](https://github.com/overfolder/overslash/issues/482)) ([d721058](https://github.com/overfolder/overslash/commit/d7210580a9294db625713de23feb2e740492f179))
* **mcp:** instance-scoped tool resync — fix 400 on templates that defer url/secret ([#466](https://github.com/overfolder/overslash/issues/466)) ([066d881](https://github.com/overfolder/overslash/commit/066d8812cc897c9c0354e96ed2fa21e9c54238bf))
* **mcp:** org-scope MCP enrollment to the subdomain ([#443](https://github.com/overfolder/overslash/issues/443)) ([932f64c](https://github.com/overfolder/overslash/commit/932f64c03df142ba1609308b32af4b8b82adc494))
* **perms:** human-readable descriptions for agent permission rules ([#486](https://github.com/overfolder/overslash/issues/486)) ([c8aeb6a](https://github.com/overfolder/overslash/commit/c8aeb6a6646767c142febefcaf8508686b05d3d5))
* **perms:** scope_param takes a list, keys carry a scope label ([#481](https://github.com/overfolder/overslash/issues/481)) ([831cd7e](https://github.com/overfolder/overslash/commit/831cd7ee63765a32b9c88f963209799250b97ebd))
* **services:** a credential template may read declared non-secret inputs ([#476](https://github.com/overfolder/overslash/issues/476)) ([710a671](https://github.com/overfolder/overslash/commit/710a6711531c475c90a5153cdcda6af7ec0e1d91))
* **services:** credential slots + jq composition templates ([#470](https://github.com/overfolder/overslash/issues/470)) ([3f0d04a](https://github.com/overfolder/overslash/commit/3f0d04a5c915132d5e20366aa6a4b4811e84270c))
* **services:** delete orphaned OAuth connection on service deletion ([#447](https://github.com/overfolder/overslash/issues/447)) ([a837b91](https://github.com/overfolder/overslash/commit/a837b9164d18db74bd4d9c63eadd6a433288cb07))
* **services:** let a user manage services/templates owned by its agents ([#454](https://github.com/overfolder/overslash/issues/454)) ([d6d068e](https://github.com/overfolder/overslash/commit/d6d068ee5bbf7df13e328a2176aad31e3bce44f1))
* **services:** Microsoft Graph (Outlook) mail service, Gmail-equivalent ([#445](https://github.com/overfolder/overslash/issues/445)) ([a902fc3](https://github.com/overfolder/overslash/commit/a902fc3952fdd770c2ad6677ca70e39680afd79b))
* **services:** per-scheme credential bindings — one labelled credential per securityScheme ([#464](https://github.com/overfolder/overslash/issues/464)) ([881fc3a](https://github.com/overfolder/overslash/commit/881fc3a4cacf92f89382d38fc0091b3ebe091f95))
* **templates:** layered service templates — extends/delta layers + the fold ([#444](https://github.com/overfolder/overslash/issues/444)) ([16fcb3c](https://github.com/overfolder/overslash/commit/16fcb3c80d78128a91f173eb98f9412c4defea66))
* **templates:** org layers can preset the per-instance surface (`delta.instance_defaults`) ([#471](https://github.com/overfolder/overslash/issues/471)) ([ba60835](https://github.com/overfolder/overslash/commit/ba6083594c21d720d26033d71342ae52bdc7365b))


### Bug Fixes

* **actions:** send a request body when the template declares one ([#465](https://github.com/overfolder/overslash/issues/465)) ([b48f94e](https://github.com/overfolder/overslash/commit/b48f94e86600710195a993311e1b8831a0ccc227))
* **approvals:** show every derived key, dedupe collapsed tiers ([#485](https://github.com/overfolder/overslash/issues/485)) ([35f197f](https://github.com/overfolder/overslash/commit/35f197f4cfe072d262f0d58494289180b5609292))
* **dashboard:** reflect real catalog allow-list so toggling a global off can't 404 ([#450](https://github.com/overfolder/overslash/issues/450)) ([5bebb5c](https://github.com/overfolder/overslash/commit/5bebb5cf88f9a845ab2fa40af29b7d9cbe890ebd))


### Performance Improvements

* **ci:** one api test binary, one coverage job (was 5 shards) ([#475](https://github.com/overfolder/overslash/issues/475)) ([d2d52e0](https://github.com/overfolder/overslash/commit/d2d52e00771f0a7f1eb1cf0078b2457e47695857))

## [0.5.0](https://github.com/overfolder/overslash/compare/v0.4.0...v0.5.0) (2026-07-08)


### Features

* **actions:** make resolved display params a first-class map for disclosure ([#426](https://github.com/overfolder/overslash/issues/426)) ([cf4db8a](https://github.com/overfolder/overslash/commit/cf4db8ae3aa6c8319216c80f4b3cb4b533336713))
* **auth:** decouple managed-IdP sign-in from invite-only admission ([#434](https://github.com/overfolder/overslash/issues/434)) ([d557486](https://github.com/overfolder/overslash/commit/d557486dda9bfa7b76e91f9534d9ef52c970ef14))
* **connections:** admin "show all users' connections" view + full management ([#407](https://github.com/overfolder/overslash/issues/407)) ([e52590f](https://github.com/overfolder/overslash/commit/e52590fdb96159ee1ee7b8a8df67311966e66094))
* **executor:** expand array-valued query params to repeated key=value pairs ([#420](https://github.com/overfolder/overslash/issues/420)) ([462ceed](https://github.com/overfolder/overslash/commit/462ceed12536f0ef29d967f06353d66b7f245776))
* **gmail:** threads, label modify/CRUD, and untrash operations ([#415](https://github.com/overfolder/overslash/issues/415)) ([98ebf4c](https://github.com/overfolder/overslash/commit/98ebf4c0c18c2abe5bf559a2f35dca12c03d930c))
* **mcp:** OAuth-authenticated MCP servers + HubSpot via remote MCP ([#418](https://github.com/overfolder/overslash/issues/418)) ([788df5e](https://github.com/overfolder/overslash/commit/788df5ea8537219de746cb5d920f14fe30577eb8))
* **members:** promote/demote org admins + fix invite-as-admin grant ([#433](https://github.com/overfolder/overslash/issues/433)) ([fcf8d24](https://github.com/overfolder/overslash/commit/fcf8d248c65999baf655be8b917aa7e737efa097))
* **oauth:** bind connections to the owner identity on import/connect (D23) ([#410](https://github.com/overfolder/overslash/issues/410)) ([5244ca0](https://github.com/overfolder/overslash/commit/5244ca02cc603f8a2e637ebcbaed9205a76a3dbe))
* **oauth:** expose provider OAuth metadata + template scopes for white-label partners ([#401](https://github.com/overfolder/overslash/issues/401)) ([b50e4f9](https://github.com/overfolder/overslash/commit/b50e4f9b37ffecb151adb0b14f1e26d2b8e98e8e))
* **oauth:** per-org oauth_redirect_url + opt-in white-label switch ([#398](https://github.com/overfolder/overslash/issues/398)) ([210a2fc](https://github.com/overfolder/overslash/commit/210a2fce8aa4fe95695e71438044df1cb025da93))
* **oauth:** resolve connections at the owner identity (D22) ([#406](https://github.com/overfolder/overslash/issues/406)) ([7a5bd8b](https://github.com/overfolder/overslash/commit/7a5bd8ba0a885fdc8f4426f06db79c523defda85))
* **oauth:** surface partial OAuth grants at discovery + self-heal NULL scopes ([#411](https://github.com/overfolder/overslash/issues/411)) ([937130b](https://github.com/overfolder/overslash/commit/937130b707c646b7213d2b08d35c3d72a298afd7))
* **oauth:** white-label connections as a token vault (POST /v1/connections/import) ([#400](https://github.com/overfolder/overslash/issues/400)) ([c93289a](https://github.com/overfolder/overslash/commit/c93289a561f3bcd84e02d89ba8553b69e58f2e13))
* **oauth:** white-label headless OAuth — URL-less auth-recovery ([#402](https://github.com/overfolder/overslash/issues/402)) ([301b02d](https://github.com/overfolder/overslash/commit/301b02da0cbeee254e2bc6241a41fe96fd79c1b5))
* **orgs:** trial mode — instance-admin managed trials + self-serve Stripe trial ([#436](https://github.com/overfolder/overslash/issues/436)) ([630be78](https://github.com/overfolder/overslash/commit/630be784acecdb0feda0f7243a89b40d11a161bf))
* save feedback ([03da0ff](https://github.com/overfolder/overslash/commit/03da0ff7fb9f3fac8a07beeab19033575638dd77))
* **services:** add built-in Google Keep (Notes) service ([#409](https://github.com/overfolder/overslash/issues/409)) ([69fb7b4](https://github.com/overfolder/overslash/commit/69fb7b46e81787ca9424f5a9f15f542014bb6e7d))
* **services:** add built-in Google Tasks service definition ([#408](https://github.com/overfolder/overslash/issues/408)) ([220a1f9](https://github.com/overfolder/overslash/commit/220a1f9aa67573cc52cbffa13348d13beade6d22))
* **services:** add LinkedIn service + OAuth provider ([#414](https://github.com/overfolder/overslash/issues/414)) ([7d3f8b5](https://github.com/overfolder/overslash/commit/7d3f8b522995a2b27a0a272bc7d1b514c6b4852a))
* **services:** add Notion service template + OAuth provider ([#417](https://github.com/overfolder/overslash/issues/417)) ([26aba42](https://github.com/overfolder/overslash/commit/26aba421ca23e31626f749e79c8f2c09f73f17b3))
* **services:** explicit disclose declarations for all shipped write actions ([#425](https://github.com/overfolder/overslash/issues/425)) ([a18bbd6](https://github.com/overfolder/overslash/commit/a18bbd6461c58b32feec818af3aa18f3d12c0258))
* **services:** org-admin curated service catalogs + hard instantiation gate ([#435](https://github.com/overfolder/overslash/issues/435)) ([95bcc3e](https://github.com/overfolder/overslash/commit/95bcc3e3f7afa6449ad9e4f50f60561969987273))
* **services:** resolve IDs to names on destructive actions and chain them into disclose ([#427](https://github.com/overfolder/overslash/issues/427)) ([2b5f97e](https://github.com/overfolder/overslash/commit/2b5f97e755dd0571b2c8a5c40698f01b1a1c7e0b))
* **services:** use_default_connection opt-out + atomic pin_service_ids ([#431](https://github.com/overfolder/overslash/issues/431)) ([493cbb8](https://github.com/overfolder/overslash/commit/493cbb88c4be9b911b1a3bb84377d3d138135150))
* **slack:** wrap Slack's MCP server with OAuth-connection auth ([#416](https://github.com/overfolder/overslash/issues/416)) ([30a830b](https://github.com/overfolder/overslash/commit/30a830be17a5f63e32774e45d506180078131b06))


### Bug Fixes

* **connections:** scope credentials page listing to the service owner ([#430](https://github.com/overfolder/overslash/issues/430)) ([0a09e88](https://github.com/overfolder/overslash/commit/0a09e88c5d1f97af3d6cd01abacf74ec9139dd00))
* **dashboard:** move use_default_connection toggle to service Connection tab ([#432](https://github.com/overfolder/overslash/issues/432)) ([814198f](https://github.com/overfolder/overslash/commit/814198f890461294a464812c7ced3af7c0916a18))
* **db:** size the connection pool and isolate background jobs to stop pool exhaustion ([#424](https://github.com/overfolder/overslash/issues/424)) ([a3df33d](https://github.com/overfolder/overslash/commit/a3df33d7b1fea459508ae34057643ad936215b32))
* **deps:** patch Dependabot security advisories ([#412](https://github.com/overfolder/overslash/issues/412)) ([107d689](https://github.com/overfolder/overslash/commit/107d68916ba19be20164be1a531677d0cd365da2))
* **hubspot:** re-sync to HubSpot's replaced MCP tool catalog + record requested scopes when /token omits scope ([#428](https://github.com/overfolder/overslash/issues/428)) ([6660857](https://github.com/overfolder/overslash/commit/6660857ae7b9b5cf61e63576754642c89ad834d8))
* **oauth:** never narrow recorded scopes on refresh; break the metadata-scope reconnect loop ([#423](https://github.com/overfolder/overslash/issues/423)) ([1b70d5a](https://github.com/overfolder/overslash/commit/1b70d5a43de10956772266b0e090bed57807510d))
* **services:** allow Write members to manage their own services ([#437](https://github.com/overfolder/overslash/issues/437)) ([3943c99](https://github.com/overfolder/overslash/commit/3943c99bfe06561362135ae4a0ffc2f5822ef28a))

## [0.4.0](https://github.com/overfolder/overslash/compare/v0.3.0...v0.4.0) (2026-06-13)


### Features

* **auth:** passwordless email magic-link login ([#385](https://github.com/overfolder/overslash/issues/385)) ([414a0b8](https://github.com/overfolder/overslash/commit/414a0b8bd66e1a411b41045522ab1d7ac631d08b))
* **identities:** add on-demand cascade-archive endpoint ([#383](https://github.com/overfolder/overslash/issues/383)) ([d3c2888](https://github.com/overfolder/overslash/commit/d3c28881bffd09f93b8b7a88afc7c83838c96b3e))
* **identities:** admin can remove user members from an org ([#393](https://github.com/overfolder/overslash/issues/393)) ([6957c8e](https://github.com/overfolder/overslash/commit/6957c8eee9719bea795e73e6c6bc0549b1a70d55))
* **infra:** provision GitHub login OAuth secrets, gate login providers ([#396](https://github.com/overfolder/overslash/issues/396)) ([3cda726](https://github.com/overfolder/overslash/commit/3cda72602ef45e932d68c2462f92c27ed1799b35))
* **login:** use landing wordmark's skewed slash on login page ([#395](https://github.com/overfolder/overslash/issues/395)) ([87c9ace](https://github.com/overfolder/overslash/commit/87c9ace13c4910c69e69fa97f91596cda08175b5))
* **oauth:** allow dashboard override of env-configured OAuth providers ([#382](https://github.com/overfolder/overslash/issues/382)) ([da661af](https://github.com/overfolder/overslash/commit/da661afac213a5cb21b78fe75860e499b2a7d697))
* **oauth:** expose raw authorize URL on upgrade_scopes reauth ([#392](https://github.com/overfolder/overslash/issues/392)) ([604e3e3](https://github.com/overfolder/overslash/commit/604e3e39b1746bf370f1bb59ed734982e9348f06))
* **oauth:** white-label custom redirect URIs for connect flows ([#388](https://github.com/overfolder/overslash/issues/388)) ([4382bba](https://github.com/overfolder/overslash/commit/4382bbac87648a48d8f254e49548f8df435c0e15))
* **services:** add hidden api-key test_email fake for eval fixtures ([#384](https://github.com/overfolder/overslash/issues/384)) ([daf1d60](https://github.com/overfolder/overslash/commit/daf1d6010c47ff1511f4a43c5a025848afb1dbe7))


### Bug Fixes

* **agents:** only badge the logged-in identity as "(you)" ([#386](https://github.com/overfolder/overslash/issues/386)) ([27d0f78](https://github.com/overfolder/overslash/commit/27d0f78fbfe36af5568a434cdfccd5d9aaff0377))
* **connections:** "Wrong account" on /connect-authorize for multi-org + admin/actor override ([#381](https://github.com/overfolder/overslash/issues/381)) ([2578103](https://github.com/overfolder/overslash/commit/25781038f1620216ebd44199b14522748a77e5d6))
* **dashboard:** don't logout on a service-auth 401 in "try it" ([#379](https://github.com/overfolder/overslash/issues/379)) ([d1fcabb](https://github.com/overfolder/overslash/commit/d1fcabb29ec616c135bf89b9254cef97bad6a5f9))
* disable local MCP to avoid errs ([82fc93e](https://github.com/overfolder/overslash/commit/82fc93e406f6fadbf71559a7b0280ba19380a12a))
* **services:** reflect provider auto-resolve in credentials_status ([#378](https://github.com/overfolder/overslash/issues/378)) ([f8ff3af](https://github.com/overfolder/overslash/commit/f8ff3affc1b0468e0321124c0410f1f2e602480d))

## [0.3.0](https://github.com/overfolder/overslash/compare/v0.2.0...v0.3.0) (2026-06-08)


### Features

* **approvals:** auto-call cascade-resolved approvals when the requester opts in ([#361](https://github.com/overfolder/overslash/issues/361)) ([498f6f9](https://github.com/overfolder/overslash/commit/498f6f9d9268875c8191ad03717a79b7165613a8))
* **audit:** optional response-body capture + transport-error audit rows ([#372](https://github.com/overfolder/overslash/issues/372)) ([3cf0e13](https://github.com/overfolder/overslash/commit/3cf0e13675d89bf4b5b88a5f154ee2d7491d2ef7))
* **audit:** surface upstream errors in audit logs, the call envelope, and the dashboard ([3e5e88a](https://github.com/overfolder/overslash/commit/3e5e88adf45395a473319b0a1f4368c3d6a8788f))
* **metrics:** distinguish upstream errors from gateway errors ([#368](https://github.com/overfolder/overslash/issues/368)) ([6828a61](https://github.com/overfolder/overslash/commit/6828a61104a43d9a8c14f4feec2254927d8a670b))
* **release:** automate tagging + changelog with release-please ([#374](https://github.com/overfolder/overslash/issues/374)) ([0714428](https://github.com/overfolder/overslash/commit/0714428115682cc31c14572bcdbf79097edc6936))
* **services:** add reminders/recurrence/colorId/sendUpdates to Google Calendar; route query params on writes ([#362](https://github.com/overfolder/overslash/issues/362)) ([90b7522](https://github.com/overfolder/overslash/commit/90b752235387312a07cc296aba3500ca530269c4))
* **services:** migrate builtin GitHub template to GitHub App user-to-server OAuth ([#358](https://github.com/overfolder/overslash/issues/358)) ([4d02ac0](https://github.com/overfolder/overslash/commit/4d02ac072789a49e5a5836f57130f4759c8ef3ac))
* **templates:** enforce x-overslash-hidden on catalog surfaces ([#366](https://github.com/overfolder/overslash/issues/366)) ([7763606](https://github.com/overfolder/overslash/commit/7763606eea942751dfec1fb4b096a2a11bde7ca9))


### Bug Fixes

* **api:** plug slow memory leak in rate-limit caches; bump prod memory to 1Gi ([#357](https://github.com/overfolder/overslash/issues/357)) ([0149cea](https://github.com/overfolder/overslash/commit/0149cea6a933753c1b6102ea0fb9b6e1cae7f0a9))
* **dashboard:** "Try It" link on service detail page should use UUID ([#367](https://github.com/overfolder/overslash/issues/367)) ([500c4ef](https://github.com/overfolder/overslash/commit/500c4ef6753ab1df8cfe0bfde831fd1131ecff4a))
* **dev:** repair `make dev` — workspace manifests + missing runtime assets ([#353](https://github.com/overfolder/overslash/issues/353)) ([1f05f30](https://github.com/overfolder/overslash/commit/1f05f307a45c5c041b2cc19b95f05d28457fc75a))
* **dev:** repair dev-stack redirects, logging, session expiry, and build caching ([#354](https://github.com/overfolder/overslash/issues/354)) ([5e8e934](https://github.com/overfolder/overslash/commit/5e8e9348c7432d5f2c9817dd71f3a4416445a06b))
* **monitoring:** gate upstream_error_rate alert behind a feature flag ([55adb8a](https://github.com/overfolder/overslash/commit/55adb8ad9294eb721edb0dd9defcfe4be7c02665))
* **release:** pin release-please target-branch to master ([ab5a5cc](https://github.com/overfolder/overslash/commit/ab5a5cc7a89eacaa4967b7e7d1599c9d0b82f15c))
* **security:** stop leaking OAuth tokens through approval envelopes and replay payloads ([#365](https://github.com/overfolder/overslash/issues/365)) ([a494ad2](https://github.com/overfolder/overslash/commit/a494ad276c9526effd3c3f1b396b5d41be8ca331))
* **services:** apply OpenAPI param defaults at runtime ([#356](https://github.com/overfolder/overslash/issues/356)) ([5e2eb85](https://github.com/overfolder/overslash/commit/5e2eb85f3f444fbbabb5e35e64f36190b9dc71ab))
* **services:** correct required_scopes for Google templates via root-level security ([#355](https://github.com/overfolder/overslash/issues/355)) ([904223b](https://github.com/overfolder/overslash/commit/904223b39e93c0a208e0d8d11f7672630e6f0ca9))
* **tests:** keep shared-router server alive across test runtimes and close finished tests' pools ([#369](https://github.com/overfolder/overslash/issues/369)) ([d2453b9](https://github.com/overfolder/overslash/commit/d2453b9d2a44b5072f93a51206d49d9dbdbd73d2))
